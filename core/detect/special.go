package detect

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func init() {
	Register(
		&Detector{
			ID: "private-key", Name: "Private key", Kind: Secret, Severity: Critical,
			Keywords: []string{"PRIVATE KEY"},
			Pattern:  Lazy(`-{4,6} ?BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)? ?-{4,6}(?:[\s\S]*?-{4,6} ?END (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)? ?-{4,6})?`),
			Match:    privateKey,
			Refine:   privateKeyRefine,
			Redact:   [2]int{36, 0},
			Source:   "https://www.rfc-editor.org/rfc/rfc7468",
			Examples: []Example{{`var k="-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA` + exB62x40 + `\n-----END RSA PRIVATE KEY-----"`, "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA" + exB62x40 + "\n-----END RSA PRIVATE KEY-----"}},
			NotMatch: []string{"-----BEGIN PUBLIC KEY-----", "-----BEGIN PRIVATE KEY-----"},
		},
		&Detector{
			ID: "jwt", Name: "JSON Web Token", Kind: Suspicious, Severity: Medium,
			Keywords: []string{"eyJ"},
			Match:    jwtMatch,
			Refine:   jwtRefine,
			Redact:   [2]int{10, 4},
			Source:   "https://www.rfc-editor.org/rfc/rfc7519",
			Examples: []Example{
				{`createClient(url,"` + makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"iss":"supabase","ref":"abcd","role":"service_role","iat":1700000000,"exp":2000000000}`) + `")`,
					makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"iss":"supabase","ref":"abcd","role":"service_role","iat":1700000000,"exp":2000000000}`)},
				{`fetch(u,{headers:{Authorization:"Bearer ` + makeJWT(`{"alg":"RS256","kid":"k7"}`, `{"iss":"https://auth.acme.io","sub":"svc-ingest","aud":"api"}`) + `"}})`,
					makeJWT(`{"alg":"RS256","kid":"k7"}`, `{"iss":"https://auth.acme.io","sub":"svc-ingest","aud":"api"}`)},
			},
			// a signature whose length its alg rules out (RFC 7518 §3) is
			// dropped with the reason, not reported
			NotMatch: []string{
				`t="` + jwtWithSig(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"u-81","iat":1700000000}`, "c2lnbmF0dXJlLW5vdC1yZWFs") + `"`,
				`t="` + jwtWithSig(`{"alg":"RS256","typ":"JWT"}`, `{"sub":"u-81","iat":1700000000}`, jwtFakeSig("rs", 32)) + `"`,
				`t="` + jwtWithSig(`{"alg":"none","typ":"JWT"}`, `{"sub":"u-81","iat":1700000000}`, jwtFakeSig("none", 32)) + `"`,
			},
		},
		&Detector{
			ID: "connection-string", Name: "Connection string with password", Kind: Secret, Severity: Critical,
			Keywords: []string{"postgres", "mysql", "mariadb", "mongodb", "redis", "amqp", "mssql", "sqlserver", "ftp", "smtp", "ldap"},
			Match:    connString,
			Redact:   [2]int{2, 2},
			Source:   "https://www.postgresql.org/docs/current/libpq-connect.html#LIBPQ-CONNSTRING-URIS",
			Examples: []Example{{`const db="postgres://app:` + exB62a + `@db.internal.acme.io:5432/prod"`, exB62a}},
			NotMatch: []string{"postgres://user:password@localhost/db", "https://example.com/a@b"},
		},
		&Detector{
			ID: "url-basic-auth", Name: "URL with embedded credentials", Kind: Suspicious, Severity: Medium,
			Keywords: []string{"://"},
			Match:    basicAuthURL,
			Redact:   [2]int{2, 2},
			Source:   "https://www.rfc-editor.org/rfc/rfc3986#section-3.2.1",
			Examples: []Example{{`fetch("https://deploy:` + exB62b + `@ci.acme.io/api")`, exB62b}},
		},
		&Detector{
			ID: "generic-secret", Name: "Generic secret", Kind: Suspicious, Severity: Medium,
			Match:  generic,
			Refine: genericRefine,
			Redact: [2]int{3, 3},
			Source: "https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/detectors/generics/generic_high_entropy_secret",
			Examples: []Example{
				{`var cfg={clientSecret:"` + exB62x40 + `"}`, exB62x40},
				{`xhr.setRequestHeader("X-Api-Key","` + exURL43 + `")`, exURL43},
				{`fetch(u,{headers:{Authorization:"Bearer ` + exURL64 + `"}})`, exURL64},
				{"fetch(`https://api.weather.example/v1?q=${q}&api_key=` + K);const K=\"" + exB62x40 + "\"", exB62x40},
			},
			NotMatch: []string{"passwordLabel", "Enter your password"},
		},
	)
}

// ---- private keys ----

var pemRe = regexp.MustCompile(`-{4,6} ?BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY(?: BLOCK)? ?-{4,6}(?:[\s\S]*?-{4,6} ?END (?:[A-Z0-9]+ )?PRIVATE KEY(?: BLOCK)? ?-{4,6})?`)

// pemBody: a key body is base64 lines, optionally after RFC 1421 headers
// (Proc-Type, DEK-Info). Code, prose or a placeholder between the
// markers is not a key.
func pemBody(b string) bool {
	b = strings.ReplaceAll(b, `\r\n`, "\n")
	b = strings.ReplaceAll(b, `\n`, "\n")
	b = strings.ReplaceAll(b, `\r`, "")
	good, bad, chars := 0, 0, 0
	for _, line := range strings.Split(b, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if strings.HasSuffix(f[0], ":") && (f[0] == "Proc-Type:" || f[0] == "DEK-Info:" || f[0] == "Comment:") {
			continue
		}
		// the key text is the last field; log prefixes, quotes and
		// concatenation come before or around it
		last := strings.Trim(f[len(f)-1], `"'+,.;)\`)
		last = strings.TrimSuffix(last, `\n`)
		if len(last) >= 16 && isBase64Text(last) {
			good++
			chars += len(last)
		} else if len(last) > 0 {
			bad++
		}
	}
	return chars >= 32 && good >= 1 && good*2 > bad
}

func isBase64Text(s string) bool {
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
			return false
		}
	}
	return true
}

var (
	pemHeader = regexp.MustCompile(`^-{4,6} ?BEGIN [^-]*-{4,6}`)
	pemFooter = regexp.MustCompile(`-{4,6} ?END `)
)

var pemUnwrap = strings.NewReplacer(`\ n`, "\n", "\\\r\n", "\n", "\\\n", "\n")

func privateKey(in Input) []Span {
	var out []Span
	for _, s := range regexSpans(pemRe, in.Value) {
		// a header alone, with no key body, is a template or a check
		body := s.Secret
		if h := pemHeader.FindStringIndex(body); h != nil {
			body = body[h[1]:]
		}
		if e := pemFooter.FindStringIndex(body); e != nil {
			body = body[:e[0]]
		}
		// "\ n" from mangled escapes; " \" line continuations of .properties and shell
		inner := strings.TrimSpace(pemUnwrap.Replace(body))
		if len(inner) < 32 || !pemBody(inner) {
			continue
		}
		out = append(out, s)
	}
	return out
}

// ---- JWT ----

// jwtDropReason: why a value with a JWT's shape is not one.
const jwtDropReason = "the header and claims of a JWT are base64url JSON; these do not decode, so this is a truncated or made-up token"

var jwtRe = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*`)

// JWTParts decodes a JWT's header and claims.
func JWTParts(tok string) (header, claims map[string]any, ok bool) {
	parts := strings.Split(tok, ".")
	if len(parts) < 2 {
		return nil, nil, false
	}
	dec := func(s string) map[string]any {
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
		if err != nil {
			return nil
		}
		var m map[string]any
		if json.Unmarshal(b, &m) != nil {
			return nil
		}
		return m
	}
	header, claims = dec(parts[0]), dec(parts[1])
	return header, claims, header != nil && claims != nil
}

func jwtMatch(in Input) []Span {
	var out []Span
	for _, s := range regexSpans(jwtRe, in.Value) {
		h, c, ok := JWTParts(s.Secret)
		if !ok {
			// two eyJ parts separated by a dot is the shape of a JWT and
			// of nothing else: a value that has it and does not decode is
			// a truncated, edited or hand-written token, which is listed
			// with that reason rather than disappearing
			s.Dropped = jwtDropReason
			out = append(out, s)
			continue
		}
		s.Extra = map[string]string{}
		if v, ok := h["alg"].(string); ok {
			s.Extra["alg"] = v
		}
		for _, k := range []string{"iss", "role", "sub", "aud", "scope",
			"repository", "workflow", "job_workflow_ref", "runner_environment",
			"project_path", "ci_config_ref_uri", "organization_slug", "pipeline_slug",
			"terraform_full_workspace", "terraform_run_phase"} {
			if v, ok := c[k]; ok {
				s.Extra[k] = toString(v)
			}
		}
		for _, k := range []string{"nbf", "iat"} {
			if v, ok := c[k].(float64); ok {
				s.Extra[k] = time.Unix(int64(v), 0).UTC().Format(time.RFC3339)
			}
		}
		if exp, ok := c["exp"].(float64); ok {
			s.Extra["exp"] = time.Unix(int64(exp), 0).UTC().Format(time.RFC3339)
		}
		if drop, cut := jwtSigCheck(in, s, h); drop != "" {
			s.Dropped = drop
		} else if cut != "" {
			s.Extra["signature"] = cut
		}
		out = append(out, s)
	}
	return out
}

func toString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

// jwsSigLens: the decoded signature length each JWS alg fixes. HMAC
// output is the hash size and ECDSA is R||S at twice the curve size
// (RFC 7518 §3.2, §3.4); RSA signatures are as long as the modulus
// (§3.3, §3.5), taken here as any key from 1024 to 8192 bits, std being
// the common 2048. EdDSA is Ed25519 or Ed448 (RFC 8037 §3.1), ES256K is
// RFC 8812 §3.2, Ed25519/Ed448 the fully specified algs of RFC 9864.
var jwsSigLens = map[string]struct {
	lo, hi, std int
	either      bool // exactly lo or exactly hi, nothing between
}{
	"HS256": {32, 32, 32, false}, "HS384": {48, 48, 48, false}, "HS512": {64, 64, 64, false},
	"RS256": {128, 1024, 256, false}, "RS384": {128, 1024, 256, false}, "RS512": {128, 1024, 256, false},
	"PS256": {128, 1024, 256, false}, "PS384": {128, 1024, 256, false}, "PS512": {128, 1024, 256, false},
	"ES256": {64, 64, 64, false}, "ES256K": {64, 64, 64, false}, "ES384": {96, 96, 96, false}, "ES512": {132, 132, 132, false},
	"EdDSA": {64, 114, 64, true}, "Ed25519": {64, 64, 64, false}, "Ed448": {114, 114, 114, false},
	"none": {0, 0, 0, false}, // §3.6: the signature MUST be empty
}

func jwsSigLen(alg string) (lo, hi, std int, either, known bool) {
	if strings.EqualFold(alg, "none") {
		alg = "none" // "None", "NONE": the alg:none bypass variants
	}
	l, ok := jwsSigLens[alg]
	return l.lo, l.hi, l.std, l.either, ok
}

// jwtSigCheck compares a compact JWS signature with the length its alg
// fixes. A signature its alg rules out cannot verify under any key, so
// the token is fabricated (a hand-made sample, a test value) or damaged:
// drop says why. A signature cut short where the text shows a cut (an
// ellipsis, a wrapped line, a run-time hole "\x00" (jsstr.Hole), the end
// of raw text) is kept with cut set: the rest may be a line further on.
// Unknown algs and JWE (an "enc" header) are left alone.
func jwtSigCheck(in Input, s Span, header map[string]any) (drop, cut string) {
	alg, _ := header["alg"].(string)
	if _, jwe := header["enc"]; jwe || alg == "" {
		return "", ""
	}
	lo, hi, std, either, known := jwsSigLen(alg)
	if !known {
		return "", ""
	}
	sig := s.Secret[strings.LastIndexByte(s.Secret, '.')+1:]
	rest := in.Value[s.End:]
	if len(rest) >= 2 && rest[0] == '.' && isB64URL(rest[1]) {
		return "", "" // a fourth segment: not a compact JWS
	}
	n := len(sig) * 6 / 8
	fits := len(sig)%4 != 1 && n >= lo && n <= hi && (!either || n == lo || n == hi)
	if fits {
		return "", ""
	}
	want := strconv.Itoa(std) + " bytes"
	switch {
	case lo != hi && !either:
		want = strconv.Itoa(lo) + " to " + strconv.Itoa(hi) + " bytes (the RSA modulus size)"
	case either:
		want = strconv.Itoa(lo) + " or " + strconv.Itoa(hi) + " bytes"
	case hi == 0:
		want = "an empty signature"
	}
	if n < lo && (strings.HasPrefix(rest, "..") || strings.HasPrefix(rest, "\u2026") || strings.HasPrefix(rest, `\u2026`) ||
		strings.HasPrefix(rest, "\x00") || (rest == "" && in.Raw) || jwtWrapped(rest, (lo*8+5)/6-len(sig))) {
		return "", strconv.Itoa(n) + " of " + want
	}
	if sig == "" {
		return "JWT has no signature although its alg is " + alg + " (RFC 7518 §3): a signing input, or a token with its signature stripped, that cannot verify", ""
	}
	return "JWT signature is " + strconv.Itoa(n) + " bytes but " + alg + " fixes " + want + " (RFC 7518 §3): fabricated or damaged, it cannot verify under any key", ""
}

// jwtWrapped: the next line starts with at least need more base64url
// characters standing alone, as the rest of a wrapped token does. A next
// line such as API_KEY=... is a new entry, not a continuation.
func jwtWrapped(rest string, need int) bool {
	for _, nl := range []string{"\r\n", "\n", "\r", `\r\n`, `\n`, `\r`} {
		if !strings.HasPrefix(rest, nl) {
			continue
		}
		next := strings.TrimLeft(rest[len(nl):], " \t")
		i := 0
		for i < len(next) && isB64URL(next[i]) {
			i++
		}
		return i >= need && (i == len(next) || strings.IndexByte(" \t\r\n\"'`,;)}\\", next[i]) >= 0)
	}
	return false
}

func isB64URL(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// jwtRefine reads the claims, then caps a token whose signature is cut
// short as a partial value is capped: what is written cannot be replayed.
func jwtRefine(in Input, sp Span) (Kind, Severity, string) {
	k, sev, note := jwtRefineClaims(in, sp)
	if cut := sp.Extra["signature"]; cut != "" {
		if k == Secret {
			k = Suspicious
		}
		if sev.Rank() > Medium.Rank() {
			sev = Medium
		}
		note = "Signature cut short (" + cut + "): the token as written cannot be replayed; look for the rest of it. " + note
	}
	return k, sev, note
}

func jwtRefineClaims(in Input, sp Span) (Kind, Severity, string) {
	role := sp.Extra["role"]
	iss := sp.Extra["iss"]
	switch {
	case role == "service_role":
		return Secret, Critical, "Supabase service_role key: it bypasses Row Level Security and gives full database access."
	case role == "anon" && (iss == "supabase" || strings.Contains(iss, "supabase")):
		return PublicByDesign, Info, "Supabase anon key: meant for client code; the protection is Row Level Security. Check RLS on every exposed table."
	case strings.EqualFold(sp.Extra["alg"], "none"):
		return Suspicious, High, "Unsigned JWT (alg:none): check whether the server accepts unsigned tokens."
	}
	// A CI/CD OIDC token is directly exchangeable for cloud credentials,
	// and its issuer says which pipeline minted it. Attributing it turns a
	// generic "hard-coded JWT" into a finding that names the repository or
	// workspace an attacker would be acting as.
	ci, claim := ciIssuer(iss)
	if ci == "" && sp.Extra["ci_config_ref_uri"] != "" {
		ci, claim = "GitLab CI", "project_path"
	}
	if ci != "" {
		who := sp.Extra[claim]
		if who == "" {
			who = sp.Extra["sub"]
		}
		note := ci + " OIDC identity token"
		if who != "" {
			note += " for " + who
		}
		note += ": it can be exchanged for cloud credentials under whatever trust policy accepts this issuer."
		if exp, ok := sp.Extra["exp"]; ok {
			if t, err := time.Parse(time.RFC3339, exp); err == nil && t.Before(time.Now()) {
				return Suspicious, Low, note + " It expired at " + exp + " by its own claims, but the claims still name the pipeline."
			}
		}
		return Secret, High, note
	}

	// A legacy Kubernetes service-account token names this issuer and
	// carries no exp: the Secret-based mechanism it comes from neither
	// expires nor rotates, so it is a permanent cluster credential.
	if iss == "kubernetes/serviceaccount" {
		if _, hasExp := sp.Extra["exp"]; !hasExp {
			return Secret, Critical, "Legacy Kubernetes service-account token: it carries no expiry and the Secret-based tokens it comes from neither expire nor rotate, so it stays valid until the Secret is deleted."
		}
		return Secret, High, "Kubernetes service-account token for " + sp.Extra["sub"] + "."
	}
	if sub := sp.Extra["sub"]; strings.HasPrefix(sub, "system:serviceaccount:") {
		return Secret, High, "Kubernetes service-account token for " + sub + ": check what the account's RoleBindings grant in the cluster."
	}

	note := "Hard-coded JWT: check what it grants and whether it is a long-lived session or service token."
	// RFC 7519: exp is the time "on or after which the JWT MUST NOT be
	// accepted", nbf the time before which the same holds, and both are
	// optional. Reading them costs no request, so say what the token's
	// own claims decide -- and never call this a revocation: the provider
	// has not been asked, and libraries that skip validation are exactly
	// why RFC 8725 exists.
	if nbf, ok := sp.Extra["nbf"]; ok {
		if t, err := time.Parse(time.RFC3339, nbf); err == nil && time.Now().Before(t) {
			return Suspicious, Low, "JWT not valid until " + nbf + " (nbf), by its own claims. Offline reading only: the issuer was not asked."
		}
	}
	exp, hasExp := sp.Extra["exp"]
	switch {
	case !hasExp:
		// no exp means a bearer token that is valid until revoked
		return Suspicious, High, note + " It carries no exp claim, so it stays valid until someone revokes it."
	case func() bool { t, err := time.Parse(time.RFC3339, exp); return err == nil && t.Before(time.Now()) }():
		return Suspicious, Low, "JWT expired at " + exp + " by its own claims. Offline reading only: the issuer was not asked, so treat this as a downgrade, not a revocation."
	default:
		if t, err := time.Parse(time.RFC3339, exp); err == nil {
			if time.Until(t) > 365*24*time.Hour {
				note += " Expires more than a year from now."
			} else if iat, ok := sp.Extra["iat"]; ok {
				if it, err := time.Parse(time.RFC3339, iat); err == nil && t.Sub(it) <= 15*time.Minute {
					return Suspicious, Low, "Short-lived JWT (issued " + iat + ", expires " + exp + "): machine-minted, so it is almost certainly dead. The claims are still worth reading."
				}
			}
		}
	}
	return Suspicious, Medium, note
}

// ciIssuer names the CI system behind an OIDC issuer, and the claim that
// identifies the pipeline. Each issuer string is the one that system's own
// documentation gives; GitLab and the self-hosted cases are left out
// because their issuer is the instance URL and cannot be matched by value.
func ciIssuer(iss string) (name, claim string) {
	switch {
	case iss == "https://token.actions.githubusercontent.com":
		return "GitHub Actions", "repository"
	case iss == "https://agent.buildkite.com":
		return "Buildkite", "pipeline_slug"
	case iss == "https://app.terraform.io":
		return "HCP Terraform", "terraform_full_workspace"
	case strings.HasPrefix(iss, "https://oidc.circleci.com/org/"):
		return "CircleCI", "sub"
	case strings.HasPrefix(iss, "https://oidc.vercel.com"):
		return "Vercel", "sub"
	case strings.HasPrefix(iss, "https://oidc.eks.") && strings.Contains(iss, ".amazonaws.com/id/"):
		return "Amazon EKS", "sub"
	}
	return "", ""
}

// makeJWT builds an example token whose fake signature has the length
// its alg fixes, so it passes jwtSigCheck.
func makeJWT(header, claims string) string {
	n := 32
	var h map[string]any
	if json.Unmarshal([]byte(header), &h) == nil {
		if alg, _ := h["alg"].(string); alg != "" {
			if _, _, std, _, ok := jwsSigLen(alg); ok {
				n = std
			}
		}
	}
	return jwtWithSig(header, claims, jwtFakeSig(header+"."+claims, n))
}

// jwtWithSig builds a token from a header, claims and an encoded signature.
func jwtWithSig(header, claims, sig string) string {
	e := base64.RawURLEncoding
	return e.EncodeToString([]byte(header)) + "." + e.EncodeToString([]byte(claims)) + "." + sig
}

// jwtFakeSig: n bytes hashed from seed, base64url; not a signature.
func jwtFakeSig(seed string, n int) string {
	var b []byte
	for i := byte(0); len(b) < n; i++ {
		d := sha256.Sum256(append([]byte(seed), i))
		b = append(b, d[:]...)
	}
	return base64.RawURLEncoding.EncodeToString(b[:n])
}

// ---- connection strings and URL credentials ----

var connRe = regexp.MustCompile(`(?i)\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|ftps?|sftp|smtps?|ldaps?)://([^:@/\s"'<>]*):([^@/\s"'<>]{3,})@([^/\s"':?<>]+)`)

func connString(in Input) []Span {
	var out []Span
	for _, m := range connRe.FindAllStringSubmatchIndex(in.Value, -1) {
		pw := in.Value[m[6]:m[7]]
		host := in.Value[m[8]:m[9]]
		if isPlaceholderPassword(pw) || strings.ContainsAny(pw, "$%{") && NotLiteral(pw) || strings.HasPrefix(pw, "$") {
			continue // $(POSTGRES_PASSWORD), ${PW}: a template
		}
		out = append(out, Span{Start: m[6], End: m[7], Secret: pw, Extra: map[string]string{
			"scheme": strings.ToLower(in.Value[m[2]:m[3]]), "user": in.Value[m[4]:m[5]], "host": host,
		}})
	}
	return out
}

// hostPlaceholder: the host of a URL built by a format call or a
// template - fmt.Sprintf("nats://user:pw@%s:%d", host, port), "{}", or
// ${HOST}. The credential before it is a literal all the same, and a
// pattern that demanded a real host read no URL there at all.
const hostPlaceholder = `%\(?[A-Za-z_]{1,20}\)?[a-z]?|\{\}|\{[A-Za-z_][A-Za-z0-9_.\-]{0,30}\}|\$\{?[A-Za-z_][A-Za-z0-9_]{0,40}\}?`

// basicRe: credentials in any URL scheme (http, nats, odbc+db2, ws...);
// the host is a domain or an internal name followed by a port or path.
// A password of three characters is still a password: what makes a
// finding here is the shape, user:secret@host, not the value's length, and
// a short one is what a proxy or a fixture URL carries. The placeholder
// list below is what keeps the fixtures out, not a minimum length.
var basicRe = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.\-]{1,20}://([^:@/\s"'<>]+):([^@/\s"'<>]{3,})@(` + hostPlaceholder + `|[a-z0-9.\-]+\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9][a-z0-9\-]{0,62}(?::\d{2,5}|/))`)

// portPayload: a "password" that is a port number, perhaps with the
// delimiter a URL-parser confusion test puts after it.
var portPayload = regexp.MustCompile(`^\d{1,5}[#?\\]*$`)

func basicAuthURL(in Input) []Span {
	// a match holds "://" and, after it, the "@" that ends the password
	if i := strings.Index(in.Value, "://"); i < 0 || strings.IndexByte(in.Value[i:], '@') < 0 {
		return nil
	}
	var out []Span
	for _, m := range basicRe.FindAllStringSubmatchIndex(in.Value, -1) {
		pw := in.Value[m[4]:m[5]]
		// a value refused here is listed with the reason, never dropped
		// in silence: admin:admin on a live host is a default login a
		// tester wants to see, even if it is no leaked secret
		dropped := ""
		switch {
		case strings.Contains(pw, "{") || strings.Contains(pw, "$"):
			dropped = "the password is a template variable, filled in at runtime"
		case portPayload.MatchString(pw) && strings.Contains(in.Value[m[2]:m[3]], "."):
			// http://google.com:80#@evil.tld/: a host and its port, an SSRF parser test
			dropped = "a host and a port before an @, the shape of a URL-parser test, not a login"
		case isPlaceholderPassword(pw):
			dropped = "a placeholder or default password (" + pw + "): worth trying on the host, but not a leaked secret"
		}
		out = append(out, Span{Start: m[4], End: m[5], Secret: pw, Dropped: dropped, Extra: map[string]string{
			"user": in.Value[m[2]:m[3]], "host": in.Value[m[6]:m[7]],
		}})
	}
	return out
}

var fillerWord = map[string]bool{"": true, "my": true, "your": true, "some": true, "the": true, "a": true, "test": true, "example": true,
	"sample": true, "dummy": true, "new": true, "db": true, "user": true, "admin": true, "app": true, "default": true, "super": true,
	"top": true, "very": true, "not": true, "notso": true, "api": true, "client": true, "root": true, "mysql": true, "postgres": true}

var placeholderPasswords = map[string]bool{
	"password": true, "pass": true, "passwd": true, "pwd": true, "secret": true, "root": true,
	"admin": true, "postgres": true, "mysql": true, "changeme": true, "test": true, "user": true,
	"guest": true, "example": true, "default": true, "redis": true, "mongo": true, "123456": true,
	"bar": true, "foo": true, "baz": true, "qux": true, "pw": true,
	// short fixture values, which only a shorter minimum length lets
	// through: https://abc:xyz@example.com and its kind
	"abc": true, "xyz": true, "123": true, "abc123": true, "qwerty": true,
	"letmein": true, "password1": true, "p4ssw0rd": true, "secret1": true,
	"hunter2": true, "topsecret": true, "mypass": true, "mypassword": true,
}

func isPlaceholderPassword(pw string) bool {
	l := strings.ToLower(pw)
	if placeholderPasswords[l] {
		return true
	}
	for _, p := range []string{"<", "${", "{{", "%s", "xxx", "***", "your", "example", "placeholder"} {
		if strings.Contains(l, p) {
			return true
		}
	}
	// my-password, your_secret, db_password: the field name with a filler
	// word, not a value (crapisecretpassword is a real weak password)
	if strings.Trim(l, "abcdefghijklmnopqrstuvwxyz-_.") == "" {
		rest := strings.NewReplacer("password", "", "passwd", "", "secret", "", "-", "", "_", "", ".", "").Replace(l)
		if rest != l && fillerWord[rest] {
			return true
		}
	}
	return false
}

// ---- generic: secret-like key name AND random-looking literal ----

var secretKeyWords = []string{
	"secret", "password", "passwd", "pwd", "token", "apikey", "api_key", "api-key",
	"accesskey", "access_key", "privatekey", "private_key", "credential", "auth",
	"signing", "bearer", "x-api-key", "client_secret", "clientsecret", "creds", "key_material", "keymaterial",
	"mackey", "mac_key", "hmackey", "hmac_key", "hmac-key", "passkey",
	// OAuth 1's own names for the two halves of an application's
	// credential: a consumer key is the public half and a consumer
	// secret the private one, but both are issued, never chosen, so a
	// literal under either name is a credential and not a lookup key.
	"consumer_key", "consumerkey", "consumer-key",
	// WeChat's JS-SDK ticket: issued from the account's access token and
	// signs every page's wx.config for two hours
	"jsapi_ticket", "jsapiticket",
}

// strongSecretEnds: a key that ends in one of these names a secret even
// when an earlier word is on the banned list (StorageAccountSecret).
var strongSecretEnds = []string{"secret", "password", "passwd", "secretkey", "secret_key", "apikey", "api_key",
	"accesskey", "access_key", "privatekey", "private_key", "_token", "authtoken", "auth_token", "accesstoken",
	"access_token", "accountkey", "account_key", "encryptionkey", "encryption_key", "masterkey", "master_key",
	"sharedkey", "shared_key"}

// strongSecretEnding: the lower-cased key k ends in a strongSecretEnds.
func strongSecretEnding(k string) bool {
	for _, e := range strongSecretEnds {
		if strings.HasSuffix(k, e) {
			return true
		}
	}
	return false
}

// bannedOverridable: banned words that a strong ending outranks.
var idSuffix = regexp.MustCompile(`(?:[a-z0-9]Id|[_\-.]id|ID)s?$`)

// bareID: keys that name an identifier under any parent (authenticatedUser.id).
var bareID = map[string]bool{"id": true, "uuid": true, "guid": true, "uid": true, "oid": true, "sid": true, "_id": true}

var bannedOverridable = map[string]bool{"storage": true, "path": true, "param": true, "count": true, "text": true}

var bannedKeyWords = []string{
	"publishable", "public", "encrypted", "csrf", "xsrf", "sitekey", "site_key", "label", "placeholder",
	"message", "msg", "text", "title", "description", "hint", "error", "tokenizer", "tokentype",
	"token_type", "tokenurl", "token_url", "endpoint", "url", "uri", "path", "route", "field",
	"input", "regex", "pattern", "nonce", "integrity", "hash", "authority", "author", "authorize",
	"oauth_url", "auth_url", "authdomain", "auth_domain", "client_id", "clientid", "length",
	"expire", "count", "storage", "cookie_name", "header_name", "key_name", "param",
	"x-amz-credential", "x-amz-signature", "x-amz-security-token", "x-goog-credential", "x-goog-signature", "enabled", "disabled",
	"sha256", "sha512", "sha384", "sha1", "md5", "digest", "fingerprint", "checksum", "thumbprint",
	"key_id", "keyid", "_kid", "fingerprint", "hashed", "descriptor",
}

// frameworkPublic are env prefixes that make a variable public by
// framework convention; they are not evidence that the value is public.
var frameworkPublic = []string{"next_public_", "nuxt_public_", "vite_", "react_app_", "expo_public_", "gatsby_", "vue_app_", "public_"}

// secretLikeKey is called for every string with a key; names repeat a lot.
var (
	secretKeyCache = newNameCache[bool](200000)
)

func secretLikeKey(key string) bool {
	return secretKeyCache.get(key, secretLikeKeyUncached)
}

func secretLikeKeyUncached(key string) bool {
	k := strings.ToLower(key)
	if k == "" || k[0] == '/' {
		return false // a route (/internal/oauth/callback/page), not a name
	}
	for _, p := range frameworkPublic {
		// NEXT_PUBLIC_PAYMENT_SECRET is a leaked secret, not a public key;
		// public_key and NEXT_PUBLIC_MAPBOX_KEY stay public
		if strings.HasPrefix(k, p) && len(k) > len(p) && serverOnlyName.MatchString(k[len(p):]) {
			k = k[len(p):]
			key = key[len(p):]
			break
		}
	}
	if idSuffix.MatchString(key) && !strings.Contains(k, "secret") {
		return false // KeyMaterialId, api_key_id: identifiers of a secret, not the secret
	}
	strong := strongSecretEnding(k)
	words := splitKeyWords(key)
	if bannedIn(k, words, strong) {
		return false
	}
	for _, w := range secretKeyWords {
		if strings.Contains(k, w) {
			return true
		}
	}
	// a key whose last word is Key/Api (encryptionKey, storage_account_key,
	// gatewayApi) qualifies too; the value test does the filtering, with the
	// stricter bar in keyedRandom
	return lastWordKey(key)
}

var lastKeyWord = regexp.MustCompile(`(?:^|[_\-.])(?i:keys?|api)$|[a-z0-9](?:Keys?|KEYS?|Api|API)$|` + keyMaterialEnd)

// keyMaterialEnd: raw key bytes (keyData, aesKeyBytes, wrapping_key_hex).
const keyMaterialEnd = `(?:^|[_\-.])(?i:key[_\-]?(?:data|bytes|octets|hex|raw|buf|buffer))$|[a-z0-9]Key(?:Data|Bytes|Octets|Hex|Raw|Buf|Buffer)$|(?:^|_)KEY_?(?:DATA|BYTES|OCTETS|HEX|RAW)$`

// lastKeyWordEnds: every match of lastKeyWord ends in one of these, in
// some case.
var lastKeyWordEnds = []string{"key", "keys", "api", "data", "bytes", "octets", "hex", "raw", "buf", "buffer"}

// mayEndFold reports whether s may end in one of ends (lower-case ASCII)
// as a case-insensitive pattern sees it: a string with a byte above
// ASCII says yes, since (?i) folds the Kelvin sign to k and the long s
// to s.
func mayEndFold(s string, ends []string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	for _, e := range ends {
		if len(s) >= len(e) && strings.EqualFold(s[len(s)-len(e):], e) {
			return true
		}
	}
	return false
}

func lastWordKey(key string) bool {
	if strings.HasSuffix(strings.ToLower(key), "publickey") || strings.HasSuffix(strings.ToLower(key), "public_key") {
		return false
	}
	if !(mayEndFold(key, lastKeyWordEnds) && lastKeyWord.MatchString(key) || strings.EqualFold(key, "key") || strings.EqualFold(key, "api")) {
		return false
	}
	l := strings.ToLower(key)
	for _, w := range idKeyWords {
		if strings.Contains(l, w) {
			return false // primaryKey, cacheKey, queryKey: identifiers, not credentials
		}
	}
	return true
}

// requestTokenName: tokens AWS APIs take to make a call idempotent. They
// identify a request and grant nothing, though "Token" is in their names.
// Paging tokens (NextToken) and ClientRequestToken are left to the
// generic reading: many of them are real tokens, and client_token
// is Vault's own credential.
var requestTokenName = regexp.MustCompile(`(?i)^(?:change|idempotency|lifecycleaction)_?token$`)

// idKeyWords: *Key names that hold identifiers or lookups.
var idKeyWords = []string{"primary", "foreign", "unique", "partition", "sort", "cache", "query", "route", "row", "item", "group",
	"lookup", "index", "map", "hot", "shortcut", "storage", "translation", "i18n", "locale", "message", "react", "list", "column",
	"table", "record", "entity", "node", "tree", "menu", "tab", "event", "metric", "feature", "flag", "config", "setting", "pref",
	"dedupe", "idempotency", "object", "bucket", "file", "path", "s3", "redis_key", "rediskey", "local", "vapid", "transport", "public"}

// cryptoKeyWord: a key-named value that is hex is a key only when the name
// says crypto; elsewhere hex under *Key is a cache key or a digest.
var cryptoKeyWord = regexp.MustCompile(`(?i)encrypt|crypt|cipher|aes|hmac|sign|secret|private|master|shared|account|storage|access|session|jwt|license|auth|wrap|(?:^|[_\-.]|[a-z0-9]K)(?i:ey[_\-]?(?:data|bytes|octets|hex|raw|buf))$|^(?i:key[_\-]?(?:data|bytes|octets|hex|raw|buf))$`)

var genericValueRe = regexp.MustCompile(`^[A-Za-z0-9+/=_\-.~:]+$`)

var queryParamRe = regexp.MustCompile(`[?&;#]([A-Za-z0-9_.\-\[\]]{2,40})=([^&#\s"'<>\x00]{16,1000})`)

// queryParams finds secret-like parameters in URLs inside a string:
// https://api.x/v1?api_key=... — the parameter name is the context.
func queryParams(in Input) []Span {
	if !strings.Contains(in.Value, "=") {
		return nil
	}
	var out []Span
	for _, m := range queryParamRe.FindAllStringSubmatchIndex(in.Value, -1) {
		name := in.Value[m[2]:m[3]]
		v := in.Value[m[4]:m[5]]
		if publicParam[strings.ToLower(name)] {
			continue
		}
		if !secretLikeKey(name) && !strings.EqualFold(name, "key") && !strings.EqualFold(name, "sig") && !strings.EqualFold(name, "signature") {
			continue
		}
		if !LooksRandom(v) {
			continue
		}
		out = append(out, Span{Start: m[4], End: m[5], Secret: v, Extra: map[string]string{"param": name}})
	}
	return out
}

// publicParam: query parameters whose value every visitor's browser is
// sent by design: gtm_auth selects a Google Tag Manager environment in
// the container snippet and grants nothing.
var publicParam = map[string]bool{"gtm_auth": true}

// authHeaders: header names that carry a credential to an API.
var authHeaders = map[string]bool{"authorization": true, "proxy-authorization": true, "x-api-key": true, "api-key": true, "apikey": true,
	"x-auth-token": true, "x-access-token": true, "private-token": true, "x-apikey": true, "x-api-token": true, "ocp-apim-subscription-key": true}

// requestCall: calls that send a request (the value is used, not just named).
var requestCall = regexp.MustCompile(`(?i)(?:^|\.)(?:fetch|axios|ajax|request|setRequestHeader|post|put|patch|get|send|open|got|ky|superagent|\$http)$`)

// serverOnlyName: names that are never meant for a browser, so a public
// framework prefix on them is a leak (NEXT_PUBLIC_STRIPE_SECRET), unlike
// NEXT_PUBLIC_MAPBOX_KEY, which is shipped on purpose.
var serverOnlyName = regexp.MustCompile(`secret|passw|private|service_?role|admin|refresh_?token|access_?token|database|db_|_db|jwt|signing|master|webhook`)

// credentialSetter: calls whose first argument is the client's credential.
var credentialSetter = regexp.MustCompile(`(?:^|\.)(?:setApiKey|setAPIKey|setToken|setAuthToken|setAccessToken|setBearerToken|setSecret|withToken|withApiKey|setCredentials|login)$`)

// credentialSDK: constructors and factories of API clients that take a
// secret credential. Public-key SDKs (Supabase, Algolia search, Firebase,
// Sentry, PostHog, Mapbox) are left out on purpose.
var credentialSDK = regexp.MustCompile(`^(?:new\s+)?(?:[\w$]+\.)*(?:OpenAI|AzureOpenAI|Anthropic|Groq|Mistral|MistralClient|CohereClient|Replicate|HfInference|Octokit|Gitlab|Stripe|Twilio|Resend|ServerClient|WebClient|LinearClient|Airtable|Shopify|Telegraf|TelegramBot|Discord|REST|Pinecone|ElevenLabsClient|Deepgram|AssemblyAI|Vonage|Plaid|PlaidApi|Mailgun|Postmark|Pusher|Ably\.Rest|Ably\.Realtime|S3Client|DynamoDBClient|BlobServiceClient|SecretClient|Client)$|(?:^|\.)(?:mailgun\.client|twilio|stripe|setApiKey)$`)

func genericRefine(in Input, sp Span) (Kind, Severity, string) {
	k := strings.ToLower(in.Key)
	if in.Call != "" && (credentialSDK.MatchString(in.Call) || (in.Key == "" && credentialSetter.MatchString(in.Call))) {
		return Secret, High, "Passed to " + in.Call + "(): the client authenticates with it, so it is a working credential, not a sample value."
	}
	// used, not just named: sent in an auth header or a request's URL
	inHeaders := strings.Contains(strings.ToLower(in.Path), "header") || requestCall.MatchString(in.Call)
	if authHeaders[k] && (inHeaders || (in.Call == "" && strings.ContainsAny(in.Key, "-") || k == "authorization" && in.Call == "")) {
		return Secret, High, "Sent in the " + in.Key + " header: a credential the client uses against an API."
	}
	if sp.Extra["param"] != "" && requestCall.MatchString(in.Call) {
		return Secret, High, "Sent as the " + sp.Extra["param"] + " URL parameter in a request."
	}
	for _, p := range frameworkPublic {
		if strings.HasPrefix(k, p) && serverOnlyName.MatchString(k[len(p):]) {
			return Secret, High, "A secret-named variable with the framework's public prefix (" + strings.ToUpper(p) + "): the bundler inlines it into client code. Move it to a server-only variable and rotate it."
		}
	}
	return Suspicious, Medium, ""
}

// docField: keys of schema and documentation entries, not values.
var docField = map[string]bool{"example": true, "examples": true, "description": true, "default": true, "sample": true,
	"placeholder": true, "pattern": true, "format": true, "type": true, "title": true, "summary": true, "enum": true, "x-example": true}

// bannedKey: the key holds one of the banned words (integrity, label...).
func bannedKey(key string) bool {
	k := strings.ToLower(key)
	words := splitKeyWords(key)
	return bannedIn(k, words, false)
}

// splitKeyWords splits a key into lower-case words at separators, case changes
// and digit runs: securityToken -> security, token.
func splitKeyWords(key string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	rs := []rune(key)
	for i, r := range rs {
		switch {
		case r == '_' || r == '-' || r == '.' || r == ' ' || r == '/' || r == ':' || r == '[' || r == ']':
			flush()
			continue
		case r >= 'A' && r <= 'Z':
			// a new word starts at a capital after a lower-case letter, or
			// before a lower-case letter in a capital run (APIKey -> API, Key)
			if i > 0 && (rs[i-1] >= 'a' && rs[i-1] <= 'z' || rs[i-1] >= '0' && rs[i-1] <= '9' ||
				i+1 < len(rs) && rs[i+1] >= 'a' && rs[i+1] <= 'z' && rs[i-1] >= 'A' && rs[i-1] <= 'Z') {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return out
}

// bannedIn reports whether a banned word (see hasBannedWord in the tests) holds for one of bannedKeyWords
// that strong (a strong secret ending) does not outrank. Each word of the
// key is looked up once, instead of each banned word walking the key.
func bannedIn(lowKey string, words []string, strong bool) bool {
	counts := func(b string) bool { return !(strong && bannedOverridable[b]) }
	for _, b := range bannedSeparated {
		if strings.Contains(lowKey, b) && counts(b) {
			return true
		}
	}
	var buf [64]byte
	for i, w := range words {
		if bannedWhole[w] && counts(w) {
			return true
		}
		if n := len(w) - 1; n > 0 && w[n] == 's' && bannedWhole[w[:n]] && counts(w[:n]) {
			return true
		}
		if i+1 < len(words) && len(w)+len(words[i+1]) <= len(buf) {
			n := copy(buf[:], w)
			n += copy(buf[n:], words[i+1])
			if bannedWhole[string(buf[:n])] && counts(string(buf[:n])) {
				return true
			}
		}
	}
	return false
}

// bannedKeyWords split by how hasBannedWord matches them: with a
// separator as a substring, without one as a word or two.
var bannedSeparated, bannedWhole = func() ([]string, map[string]bool) {
	var sep []string
	whole := map[string]bool{}
	for _, b := range bannedKeyWords {
		if strings.ContainsAny(b, "_-") {
			sep = append(sep, b)
		} else {
			if len(b) > 64 {
				panic("banned key word longer than bannedIn's buffer: " + b)
			}
			whole[b] = true
		}
	}
	return sep, whole
}()

// parentSegment: the path segment above the last one.
func parentSegment(path, key string) string {
	// a key with dots of its own ({"github-oauth": {"github.com": ...}})
	// is one segment, not two: cut it off whole before splitting
	if key != "" && strings.Contains(key, ".") && strings.HasSuffix(path, "."+key) {
		path = path[:len(path)-len(key)-1] + ".x"
	}
	segs := strings.Split(path, ".")
	if len(segs) < 2 {
		return ""
	}
	return segs[len(segs)-2]
}

// strongKeyWord: the key names a secret by itself (not only by ending in Key).
func strongKeyWord(key string) bool {
	k := strings.ToLower(key)
	for _, w := range secretKeyWords {
		if strings.Contains(k, w) {
			return true
		}
	}
	return false
}

// propertyPath reports whether v is a dotted path of property names and
// array indices (body.0.declarations.0.init.callee): four or more
// segments, each all letters or all digits, with at least one of each.
// A token's segments mix letters and digits (a JWT's, a dotted key's).
func propertyPath(v string) bool {
	if strings.Count(v, ".") < 3 {
		return false
	}
	words, nums := false, false
	for _, seg := range strings.Split(v, ".") {
		if seg == "" {
			return false
		}
		if allDigits(seg) {
			nums = true
			continue
		}
		for i := 0; i < len(seg); i++ {
			if c := seg[i]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
				return false
			}
		}
		words = true
	}
	return words && nums
}

func generic(in Input) []Span {
	if in.Raw {
		return nil
	}
	if q := queryParams(in); len(q) > 0 {
		return q
	}
	key := in.Key
	val := in.Value
	off := 0
	if key == "" && in.Arg == 1 && credentialSetter.MatchString(in.Call) {
		key = "apiKey" // sgMail.setApiKey("…"), client.setToken("…")
	}
	if lk := strings.ToLower(key); lk == "authorization" || strings.HasSuffix(lk, "-authorization") || strings.HasSuffix(lk, "_authorization") {
		if strings.HasPrefix(val, "SharedKey ") || strings.HasPrefix(val, "SharedKeyLite ") {
			if i := strings.LastIndexByte(val, ':'); i > 0 {
				val, off = val[i+1:], i+1 // Azure Storage: SharedKey account:signature
			}
		}
		for _, p := range []string{"Bearer ", "bearer ", "Token ", "token ", "Basic "} {
			if strings.HasPrefix(val, p) {
				val, off = val[len(p):], len(p)
				break
			}
		}
		// a bearer credential is sent as is: a random-looking token body
		// is enough, whatever its alphabet statistics
		if len(val) >= 20 && len(val) <= 1024 && genericValueRe.MatchString(val) && tokenBody(val) && !NotLiteral(val) && !FailsKnownChecksum(val) {
			return []Span{{Start: off, End: off + len(val), Secret: val}}
		}
	} else if !secretLikeKey(key) {
		if rest := publicPrefixRest(key); rest != "" && secretLikeKey(rest) && LooksRandom(val) {
			// listed, never silent: NEXT_PUBLIC_ALCHEMY_KEY is public by the
			// framework's convention, and still a key anyone can use
			return []Span{{Start: off, End: off + len(val), Secret: val,
				Dropped: "the name carries a framework-public prefix (" + key[:len(key)-len(rest)] + "): the build ships it to every browser by design, so it is a client key - still worth checking what it allows"}}
		}
		// the parent names it: {"github-oauth": {"github.com": "..."}},
		// {"secrets": {"stripe": "..."}}
		p := parentSegment(in.Path, in.Key)
		if p == "" || !secretLikeKey(p) || lastWordKey(p) || bannedKey(key) || docField[strings.ToLower(key)] || idSuffix.MatchString(key) || strings.EqualFold(key, "aaguid") || bareID[strings.ToLower(key)] {
			return nil // integrity under js-tokens, example under password
		}
		key = p
	}
	if requestTokenName.MatchString(lastSegment(in.Key)) && (prUUID.MatchString(val) || LooksRandom(val)) {
		// listed, never silent: the name is a credential word, the value is not one
		return []Span{{Start: off, End: off + len(val), Secret: val,
			Dropped: "the name is an AWS request token (ChangeToken, IdempotencyToken, LifecycleActionToken): an identifier that makes a call idempotent, not a credential"}}
	}
	if propertyPath(val) {
		return nil // body.0.body.body.4.argument: a path into a syntax tree
	}
	if prUUID.MatchString(val) {
		// UUID-shaped API keys (Heroku, Azure APIM, many SaaS): only under a
		// name that is a credential by itself
		named := strongKeyWord(key) || (lastWordKey(key) && !strings.EqualFold(strings.TrimSpace(key), "key") && !strings.EqualFold(strings.TrimSpace(key), "api"))
		if named && !idSuffix.MatchString(in.Key) && !strings.Contains(strings.ToLower(key), "id") {
			return []Span{{Start: off, End: off + len(val), Secret: val}}
		}
		return nil
	}
	if punctuatedKey(key, val) {
		return []Span{{Start: off, End: off + len(val), Secret: val}}
	}
	if len(val) >= 6 && allDigits(val) {
		return digitSecret(key, val, off)
	}
	if !(LooksRandom(val) || gibberishToken(val)) || FailsKnownChecksum(val) || weakBasicPair(val) {
		if r := notRandomReason(val); r != "" && !FailsKnownChecksum(val) && !weakBasicPair(val) {
			return []Span{{Start: off, End: off + len(val), Secret: val, Dropped: r}}
		}
		return nil
	}
	if !strongKeyWord(key) && lastWordKey(key) {
		// only the bare Key/Api word: demand a long value, and hex only
		// under a crypto name
		// a bare "key" holding 32+ random hex chars is a raw key (crypto
		// configs, KAT files, Key = 0x...); other *Key names with hex are
		// usually IDs or hashes
		bareKey := strings.EqualFold(strings.TrimSpace(key), "key") && !patternedHex(val)
		// <service>_key holding 32+ random hex (twilio_key, madkudu_key):
		// an API key; a bare key or *Key of a lookup needs more
		serviceKey := !bareKey && !strings.EqualFold(strings.TrimSpace(key), "key") && len(val) >= 32 && !patternedHex(val) && serviceKeyName.MatchString(key)
		short := len(val) < 20 && !(len(val) >= 16 && threeClasses(val))
		if short || (isHexish(val) && !cryptoKeyWord.MatchString(key) && !(bareKey && len(val) >= 32) && !serviceKey) {
			return nil
		}
	}
	return []Span{{Start: off, End: off + len(val), Secret: val}}
}

// digitSecret judges a value of digits alone under a credential name.
// The randomness tests read such a value as no token at all (one class,
// ten symbols), so it was dropped in silence - AES_KEY = "5752811392812820",
// a 64-digit SharedSecret. Sixteen or more digits that are random in their
// own alphabet, under a name that is a secret by itself or names a
// service's key, are reported; anything shorter or weaker is listed with
// the reason, since a numeric secret is still a secret.
func digitSecret(key, val string, off int) []Span {
	strong := strongKeyWord(key) || cryptoKeyWord.MatchString(key) || serviceKeyName.MatchString(key)
	if len(val) >= 16 && len(val) <= 128 && strong && randomDigits(val) {
		return []Span{{Start: off, End: off + len(val), Secret: val}}
	}
	return []Span{{Start: off, End: off + len(val), Secret: val,
		Dropped: "digits only under a credential name: likely an ID, a count or a timestamp, possibly a weak numeric secret"}}
}

// randomDigits: digits drawn at random, not a count, a run or a pattern -
// most of the ten digits present, no digit repeated five times in a row,
// and no long ascending or descending run.
func randomDigits(v string) bool {
	var seen [10]bool
	distinct, same, up, down := 0, 1, 1, 1
	for i := 0; i < len(v); i++ {
		d := v[i] - '0'
		if !seen[d] {
			seen[d] = true
			distinct++
		}
		if i == 0 {
			continue
		}
		p := v[i-1] - '0'
		same, up, down = bump(d == p, same), bump(d == (p+1)%10, up), bump(p == (d+1)%10, down)
		if same >= 5 || up >= 5 || down >= 5 {
			return false
		}
	}
	return distinct >= 8
}

func bump(ok bool, n int) int {
	if ok {
		return n + 1
	}
	return 1
}

// publicPrefixRest: the name after a framework-public prefix
// (NEXT_PUBLIC_, VITE_, REACT_APP_...), or "" without one.
func publicPrefixRest(key string) string {
	k := strings.ToLower(key)
	for _, p := range frameworkPublic {
		if strings.HasPrefix(k, p) && len(k) > len(p) {
			return key[len(p):]
		}
	}
	return ""
}

// notRandomReason: a value under a credential name that is shaped like a
// token - one run of 16+ token characters, letters and digits - but fails
// the randomness test. Most are placeholders or hand-typed keys
// (HGrss0Xy453456546gdfg..., a key with a counting run typed into it);
// a few are real. They are listed with the reason instead of dropped.
func notRandomReason(v string) string {
	if len(v) < 16 || len(v) > 256 || !genericValueRe.MatchString(v) || NotLiteral(v) || IdentifierLike(v) || structuredNonSecret(v) {
		return ""
	}
	letters, digits := 0, 0
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			letters++
		}
	}
	if letters < 4 || digits < 2 || letters+digits < len(v)*3/4 {
		return ""
	}
	return "under a credential name, but the value does not read as random (a counting run, a repeated pattern or typed text): likely a placeholder or a hand-made key"
}

// serviceKeyName: <service>_key / <service>ApiKey: a vendor word then Key
// or Api, as config files name credentials. More than one word before it
// is the same name with the component spelled out
// (kubeadm_certificate_key), which a single-word pattern read as no
// credential name at all. What keeps a lookup key out is secretLikeKey,
// which every caller passes first: cache_key and partition_key never
// reach this.
var serviceKeyName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{2,}(?:[_\-.][A-Za-z0-9]+)*(?:[_\-.]?(?:api|API|Api))?[_\-.]?(?:key|KEY|Key)$`)

// threeClasses: upper- and lower-case letters and digits.
func threeClasses(v string) bool {
	var u, l, d bool
	for _, c := range v {
		u = u || c >= 'A' && c <= 'Z'
		l = l || c >= 'a' && c <= 'z'
		d = d || c >= '0' && c <= '9'
	}
	return u && l && d
}

// patternedHex: hex test keys made of counting or repeating bytes
// (000102..., 00112233..., fffefd..., ef012345ef012345).
func patternedHex(v string) bool {
	b, err := hex.DecodeString(v)
	if err != nil || len(b) < 8 {
		return false
	}
	steps := map[int]int{}
	for i := 1; i < len(b); i++ {
		steps[(int(b[i])-int(b[i-1])+256)%256]++
	}
	for _, n := range steps {
		if n*2 >= len(b) {
			return true // mostly one step: a counter
		}
	}
	for p := 1; p <= 8 && p*2 <= len(b); p++ {
		same := true
		for i := p; i < len(b) && same; i++ {
			same = b[i] == b[i-p]
		}
		if same {
			return true
		}
	}
	return false
}

var shortPrefix = regexp.MustCompile(`^[a-z]{2,6}[-_]([A-Za-z0-9]+)$`)

// LooksRandom is the value test used by generic detectors: a single token
// of 16–1024 characters, entropy of at least 3 bits per character, at least
// two digits, and letters of both cases or hex.
func LooksRandom(v string) bool {
	if len(v) >= 66 && (strings.HasPrefix(v, "0x") || strings.HasPrefix(v, "0X")) && prHex.MatchString(v[2:]) {
		v = v[2:] // 0x + 64 hex: an Ethereum private key (40 hex is a public address)
	}
	if len(v) < 16 || len(v) > 1024 || !genericValueRe.MatchString(v) {
		return false
	}
	if structuredNonSecret(v) || NotLiteral(v) || IdentifierLike(v) || encryptedValue.MatchString(v) {
		return false
	}
	if strings.Count(v, ".") > 2 && !strings.HasPrefix(v, "eyJ") && !randomSegments(v) {
		return false
	}
	if len(v) <= 96 {
		// short and medium values: the ripsecrets probability test; a
		// short lower-case prefix (sk-, cs_, key_) is judged apart from
		// the body, whose alphabet it would otherwise skew
		if randomByP(v) {
			return true
		}
		if m := shortPrefix.FindStringSubmatch(v); m != nil && len(m[1]) >= 24 && !IdentifierLike(m[1]) {
			return randomByP(m[1])
		}
		if randomSegments(v) {
			return true
		}
		if DigitHeavyRandom(v) {
			return true
		}
		// a lower-case token with one or two capitals (nwA9d0mv4juqgv…)
		if up := countUpper(v); up > 0 && up <= 2 && len(v) >= 24 {
			return randomByP(strings.ToLower(v))
		}
		return false
	}
	if Entropy(v) < 3.0 {
		return false
	}
	digits, upper, lower := 0, 0, 0
	for _, c := range v {
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= 'a' && c <= 'z':
			lower++
		}
	}
	switch {
	case digits >= 2 && (upper > 0 || isHexish(v)):
		// the usual case: mixed letters and digits
	case len(v) >= 24 && upper >= 3 && lower >= 3 && Entropy(v) >= 4.0 && maxRun(v, isLower) < 8 && maxRun(v, isUpper) < 8:
		// random base62 can have few digits; words and identifiers have
		// long letter runs, random text does not
	default:
		return false
	}
	// identifiers like some.module.path or CONSTANT_NAMES are not secrets
	if strings.Count(v, ".") > 2 && !strings.HasPrefix(v, "eyJ") {
		return false
	}
	return !NotLiteral(v) && !IdentifierLike(v) && !encryptedValue.MatchString(v)
}

// assetPath: a file path or name with a build hash and an extension.
var assetPath = regexp.MustCompile(`(?i)(?:^|/)[\w.\-]+\.(?:m?js|cjs|css|map|json|html?|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|wasm|txt|xml|ya?ml|md|tsx?|jsx|vue|lock)$`)

// randomSegments: a token built of parts (pk.<body>.<sig>, 12345678:<body>,
// key=<body>) whose alphabet as a whole is mixed is judged by its long
// parts: random if the longest part of 16+ characters is random in its own
// alphabet and contains a digit, and no long part reads as words.
func randomSegments(v string) bool {
	if assetPath.MatchString(v) {
		return false // static/chunks/1684-08019c4b192a38b4.js: a hashed file name
	}
	parts := strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune("._:=-/~+", r) })
	if len(parts) < 2 {
		return false
	}
	best := ""
	for _, p := range parts {
		if len(p) >= 16 && IdentifierLike(p) {
			return false
		}
		if len(p) > len(best) {
			best = p
		}
	}
	if len(best) >= 16 && strings.ContainsAny(best, "0123456789") && randomByP(best) && Entropy(best) >= 3.5 {
		return true
	}
	// short parts in one alphabet (z2r2efxos_2crg9w6r464i6f-4vg9whg): judge them joined
	joined := strings.Join(parts, "")
	return len(joined) >= 24 && (prLowNum.MatchString(joined) || prCapNum.MatchString(joined)) &&
		strings.ContainsAny(joined, "0123456789") && randomByP(joined) && Entropy(joined) >= 3.8
}

func countUpper(v string) int {
	n := 0
	for _, c := range v {
		if c >= 'A' && c <= 'Z' {
			n++
		}
	}
	return n
}

func isLower(c rune) bool { return c >= 'a' && c <= 'z' }
func isUpper(c rune) bool { return c >= 'A' && c <= 'Z' }

// maxRun is the longest run of characters matching f.
func maxRun(v string, f func(rune) bool) int {
	best, cur := 0, 0
	for _, c := range v {
		if f(c) {
			cur++
			if cur > best {
				best = cur
			}
		} else {
			cur = 0
		}
	}
	return best
}

func isHexish(v string) bool {
	for _, c := range v {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == '-') {
			return false
		}
	}
	return true
}

// Entropy returns the Shannon entropy of s in bits per character.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, f := range freq {
		if f == 0 {
			continue
		}
		p := float64(f) / n
		h -= p * math.Log2(p)
	}
	return h
}

var loginName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._@\-]{0,63}$`)

// weakBasicPair: base64 of "user:password" whose password is a placeholder
// or a plain word (root:admin, wrong:creds) - a fixture, not a credential.
func weakBasicPair(v string) bool {
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(b), ":")
	if !ok || !loginName.MatchString(user) || !isPrintableLine(string(b)) {
		return false // random bytes, not a user:password pair
	}
	return isPlaceholderPassword(pass) || len(pass) < 4
}

// privateKeyRefine: an encrypted key (PKCS#8 ENCRYPTED, PEM Proc-Type
// ENCRYPTED, OpenSSH with a cipher) is usable only with its passphrase.
func privateKeyRefine(_ Input, sp Span) (Kind, Severity, string) {
	if encryptedKey(sp.Secret) {
		return Review, Medium, "Encrypted private key: usable only with its passphrase. Look for the passphrase near it (config, env, CI variables) before treating it as exposed."
	}
	return Secret, Critical, ""
}

func encryptedKey(pem string) bool {
	if strings.Contains(pem, "ENCRYPTED PRIVATE KEY") || strings.Contains(pem, "Proc-Type: 4,ENCRYPTED") {
		return true
	}
	if !strings.Contains(pem, "OPENSSH PRIVATE KEY") {
		return false
	}
	// openssh-key-v1\0, then a length-prefixed cipher name ("none" when
	// unencrypted)
	body := pem[strings.Index(pem, "-----")+5:]
	if i := strings.Index(body, "-----"); i >= 0 {
		body = body[i+5:]
	}
	body = strings.Split(body, "-----END")[0]
	body = strings.NewReplacer("\\n", "", "\n", "", "\r", "", " ", "", "\t", "").Replace(body)
	if len(body) > 64 {
		body = body[:64]
	}
	b, err := base64.StdEncoding.DecodeString(body[:len(body)/4*4])
	if err != nil || len(b) < 19 || string(b[:15]) != "openssh-key-v1\x00" {
		return false
	}
	n := int(b[15])<<24 | int(b[16])<<16 | int(b[17])<<8 | int(b[18])
	if n <= 0 || 19+n > len(b) {
		return false
	}
	return string(b[19:19+n]) != "none"
}

// cryptoSecretName: names of keys that encrypt or sign (not passwords).
var cryptoSecretName = regexp.MustCompile(`(?i)(?:encryption|secret|signing|hmac|mac|jwt|session|cookie|cipher|aes|master|app)[_\-]?(?:key|secret)|secret[_\-]?key[_\-]?base`)

// punctuatedKey: generated keys from punctuation-rich alphabets (Django,
// WordPress, "openssl rand" pasted into YAML) under a crypto key name.
func punctuatedKey(key, v string) bool {
	if !cryptoSecretName.MatchString(key) || len(v) < 24 || len(v) > 128 || strings.ContainsAny(v, " \t\n") || genericValueRe.MatchString(v) {
		return false // plain-alphabet values take the usual test
	}
	if NotLiteral(v) || encryptedValue.MatchString(v) || strings.Contains(v, "${") || strings.Contains(v, "{{") || strings.Contains(v, "%s") {
		return false
	}
	var up, lo, di, sy int
	for _, c := range v {
		switch {
		case c >= 'A' && c <= 'Z':
			up++
		case c >= 'a' && c <= 'z':
			lo++
		case c >= '0' && c <= '9':
			di++
		case c > 0x20 && c < 0x7f:
			sy++
		default:
			return false
		}
	}
	return sy >= 3 && di >= 2 && up+lo >= 8 && Entropy(v) >= 4.3
}
