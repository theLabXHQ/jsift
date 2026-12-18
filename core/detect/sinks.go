package detect

import (
	"regexp"
	"strings"
)

// Detectors driven by where a value is used rather than by its format:
// literal keys passed to signing/encryption APIs, and passwords compared
// in client code. Shapes come from real reports (research notes S10, S11).

func init() {
	Register(
		&Detector{
			ID: "signing-secret", Name: "Hard-coded signing or encryption key", Kind: Secret, Severity: High,
			Match:  signingSecret,
			Refine: signingRefine,
			Redact: [2]int{2, 2},
			Source: "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html",
			Examples: []Example{
				{`const t=jwt.sign({sub:1},"` + exB62a + `",{expiresIn:"1h"})`, exB62a},
				{`var h=CryptoJS.HmacSHA256(msg,"` + exB62b + `").toString()`, exB62b},
				{`var K="` + exB62c + `";CryptoJS.AES.decrypt(c,K)`, exB62c},
				{`var m=crypto.createHmac("sha256","` + exHex32a + `")`, exHex32a},
			},
			NotMatch: []string{"sha256"},
		},
		&Detector{
			ID: "password-compare", Name: "Password checked in client code", Kind: Secret, Severity: Medium,
			Match:  passwordCompare,
			Redact: [2]int{1, 1},
			Source: "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password",
			Examples: []Example{
				{`if(prompt("Password")==="Adm1nP4ss2026"){unlock()}`, "Adm1nP4ss2026"},
				{`const p=prompt("pw");if(p==="s3cr3t-door"){go()}`, "s3cr3t-door"},
				{`if(form.password.value=="hunter2hunter"){ok()}`, "hunter2hunter"},
			},
			NotMatch: []string{},
		},
		&Detector{
			ID: "hardcoded-password", Name: "Hard-coded password", Kind: Secret, Severity: Medium,
			Match:  hardcodedPassword,
			Redact: [2]int{1, 1},
			Source: "https://cwe.mitre.org/data/definitions/259.html",
			Examples: []Example{
				{"class L{testingUsername=`testing@acme.io`;testingPassword=`IamUsedForTesting`}", "IamUsedForTesting"},
				{`fill("#password","Winter2026!")`, "Winter2026!"},
				{`var cfg={adminPass:"letMeIn-Prod"}`, "letMeIn-Prod"},
			},
			NotMatch: []string{},
		},
		&Detector{
			ID: "prefixed-token", Name: "Unknown-format prefixed token", Kind: Suspicious, Severity: Medium,
			Keywords: []string{"_", "-"},
			Match:    prefixedToken,
			Redact:   [2]int{6, 3},
			Source:   "https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/",
			Examples: []Example{
				{`var x = "zq7_QpAKmdcX9GDYLXuAy5XYREjBdAGM2EQXv4Lp";`, "zq7_QpAKmdcX9GDYLXuAy5XYREjBdAGM2EQXv4Lp"},
				{`cfg.k = "orbx_live_Hk3mQ9pL2vX7wR4tY8zN1cB6dF0gJ5sA";`, "orbx_live_Hk3mQ9pL2vX7wR4tY8zN1cB6dF0gJ5sA"},
			},
			NotMatch: []string{"css-abc123", "main_4f2a9c1b", "webpack_require_module_cache_entries", "sha_" + "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		},
		&Detector{
			ID: "env-fallback-secret", Name: "Hard-coded fallback for a secret env variable", Kind: Secret, Severity: Medium,
			Match:  envFallback,
			Redact: [2]int{1, 1},
			Source: "https://cwe.mitre.org/data/definitions/1188.html",
			Examples: []Example{
				{`const JWT_SECRET = process.env.JWT_SECRET || "secret";`, "secret"},
				{`const k = process.env.STRIPE_KEY ?? "sk_dev_local_123";`, "sk_dev_local_123"},
			},
			NotMatch: []string{},
		},
		&Detector{
			ID: "cognito-identity-pool", Name: "AWS Cognito identity pool ID", Kind: Review, Severity: Medium,
			Keywords:  []string{"-1:", "-2:", "-3:", "-4:", "-5:", "-6:", "-7:"},
			Pattern:   lazyBoundary(`(?:us|eu|ap|ca|sa|me|af|il|mx)-(?:gov-)?[a-z]+-\d:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`),
			Redact:    [2]int{14, 4},
			CheckNote: "Identity pool IDs ship with Amplify apps, but the pool may hand out AWS credentials to anyone. Check what the unauthenticated role allows (cognito-identity GetId + GetCredentialsForIdentity) and whether self sign-up is open.",
			Source:    "https://docs.aws.amazon.com/cognito/latest/developerguide/identity-pools.html",
			Examples:  []Example{{`Amplify.configure({Auth:{identityPoolId:"us-east-1:` + exUUID + `",region:"us-east-1"}})`, "us-east-1:" + exUUID}},
		},
		&Detector{
			ID: "google-oauth-client-secret", Name: "Google OAuth client secret", Kind: Secret, Severity: High,
			Keywords: []string{"GOCSPX-"},
			Pattern:  lazyBoundary(`GOCSPX-[A-Za-z0-9_\-]{28}`),
			Redact:   [2]int{10, 4},
			Source:   "https://developers.google.com/identity/protocols/oauth2",
			Examples: []Example{{`var c={client_secret:"GOCSPX-` + exURL35[:28] + `"}`, "GOCSPX-" + exURL35[:28]}},
		},
	)
}

// signingAPIs maps a call's last name segments to the argument holding the key.
var signingAPIs = map[string]int{
	"jwt.sign": 2, "jwt.verify": 2, "jsonwebtoken.sign": 2, "jsonwebtoken.verify": 2, "jws.sign": 2, "jwt.decode": 2,
	"HmacSHA1": 2, "HmacSHA224": 2, "HmacSHA256": 2, "HmacSHA384": 2, "HmacSHA512": 2, "HmacSHA3": 2, "HmacMD5": 2, "HmacRIPEMD160": 2,
	"AES.encrypt": 2, "AES.decrypt": 2, "DES.encrypt": 2, "DES.decrypt": 2, "TripleDES.encrypt": 2, "TripleDES.decrypt": 2,
	"Rabbit.encrypt": 2, "Rabbit.decrypt": 2, "RC4.encrypt": 2, "RC4.decrypt": 2,
	"createHmac": 2, "createCipheriv": 2, "createDecipheriv": 2, "setPrivateKey": 1, "setCipherKey": 1, "setEncryptionCipherKey": 1, "setDecryptionCipherKey": 1,
	"PBKDF2": 1, "SecretKeySpec": 1, "jwt.encode": 2, "JWT.encode": 2, "hmac.new": 1, "HMAC.new": 1, "SignedString": 1,
	"HMAC.digest": 2, "OpenSSL::HMAC.hexdigest": 2, "hash_hmac": 2, "Mac.init": 1,
}

func signingKeyArg(call string) (int, bool) {
	if call == "" {
		return 0, false
	}
	parts := strings.Split(strings.TrimPrefix(call, "new "), ".")
	for n := 2; n >= 1; n-- {
		if len(parts) >= n {
			if a, ok := signingAPIs[strings.Join(parts[len(parts)-n:], ".")]; ok {
				return a, true
			}
		}
	}
	return 0, false
}

func signingSecret(in Input) []Span {
	if in.Raw || in.Arg == 0 {
		return nil
	}
	want, ok := signingKeyArg(in.Call)
	if !ok || in.Arg != want {
		return nil
	}
	v := in.Value
	if len(v) < 6 || len(v) > 512 || strings.ContainsAny(v, " \n\x00") || strings.Trim(v, "*•.") == "" {
		return nil // masked: ********
	}
	switch strings.ToLower(v) {
	case "sha1", "sha256", "sha384", "sha512", "md5", "hex", "base64", "utf8", "utf-8", "aes-256-cbc", "aes-128-cbc", "aes-256-gcm":
		return nil
	}
	return []Span{{Start: 0, End: len(v), Secret: v}}
}

func signingRefine(in Input, _ Span) (Kind, Severity, string) {
	return Secret, High, "Literal key passed to " + in.Call + "(): anyone with the bundle can forge these tokens or signatures, or decrypt this data."
}

var passwordWord = regexp.MustCompile(`(?i)^(?:pass|pw|pwd|pswrd|psw|passw|pin|.*[_-]pw|.*pa?ss?(?:wd|wrd|word|wod)|.*passwor.*|(?:mysql|db|admin|user|root|smtp|redis|ftp|mail|sql|ldap|proxy|app|api|svc|service)_?(?:pass|pwd)|.*[_-](?:pass|pwd)|passcode|passphrase|secret|.*password.*|.*passwd.*|.*passcode.*|.*pass_?word.*|admin_?pass|user_?pass|master_?key|secret_?key|access_?code)$`)

// passwordName reports whether a compared expression names a password: the
// last meaningful segment of x.y.z, ignoring .value/.text tails. Call
// results do not count, except prompt().
var leadingIdent = regexp.MustCompile(`^[_$][A-Za-z0-9_$]*$`)

var passwordNameCache = newNameCache[bool](200000)

func passwordName(c string) bool { return passwordNameCache.get(c, passwordNameUncached) }

func passwordNameUncached(c string) bool {
	if c == "prompt()" {
		return true
	}
	if l := strings.ToLower(c); strings.HasPrefix(l, "require_") || strings.HasPrefix(l, "init_") {
		return false // esbuild module wrappers (require_plugin_pass)
	}
	if strings.HasSuffix(c, ")") {
		return false
	}
	segs := strings.Split(c, ".")
	for len(segs) > 1 {
		switch strings.ToLower(segs[len(segs)-1]) {
		case "value", "val", "text", "current", "data", "input":
			segs = segs[:len(segs)-1]
			continue
		}
		break
	}
	last := segs[len(segs)-1]
	if minifiedName(last) {
		return false // pW, sPw: a minifier's name, not a word
	}
	return mayHoldFold(last, passwordWordParts) && passwordWord.MatchString(last)
}

// minifiedName reports whether a short name is a minifier's: at most three
// characters with a lower-case letter followed by an upper-case one (pW,
// aPw). A person writes pw, PW or Pw; a minifier writes whatever is free.
func minifiedName(s string) bool {
	if len(s) > 3 {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i-1] >= 'a' && s[i-1] <= 'z' && s[i] >= 'A' && s[i] <= 'Z' {
			return true
		}
	}
	return false
}

// passwordWordParts: every match of passwordWord holds one of these, in
// some case (pass, pwd, pswrd, pin, secret, master_key, access_code).
var passwordWordParts = []string{"pa", "ps", "pw", "pin", "secret", "key", "code"}

// mayHoldFold reports whether s may hold one of words (lower-case ASCII)
// as a case-insensitive pattern sees it: a string with a byte above
// ASCII says yes, since (?i) folds the Kelvin sign to k and the long s
// to s.
func mayHoldFold(s string, words []string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	for _, w := range words {
		if containsFold(s, w) {
			return true
		}
	}
	return false
}

// passwordAbout: the name answers a question about a password, or names
// something beside one, so the value is not the password.
// cannotHaveUsernamePasswordPort is the WHATWG URL specification's own
// getter, and its value - "file" - was reported under a password name;
// hasPassword and supportsPassword read the same way. A name whose last
// word is a thing that is not a credential (Port, Scheme, Version) names
// that thing.
//
// Only prefixes that yield a judgement belong here. A verb that TAKES a
// password - setPassword, checkPassword, verifyPassword, comparePassword -
// is handed the password, and listing those would drop real passwords
// (verifyPassword: 'W@ane1sn!!' in a fixture). The word list is also
// scoped with (?i:...) rather than a leading (?i), because under (?i) the
// [A-Z_] that follows it matches lower case too, and "use" then matched
// userPassword.
var passwordAbout = regexp.MustCompile(`^(?i:can|cannot|cant|has|have|had|is|are|was|were|should|shall|will|would|must|may|needs?|allows?|supports?|contains?|includes?|enables?|disables?)(?:[A-Z_]|$)|(?i:port|host|hostname|scheme|protocol|count|index|idx|mode|flag|state|status|size|offset|version|locale|format|encoding|charset|algorithm|algo|cipher|iterations|rounds|attempts|retries|timeout|expiry|expires|ttl|age|score|entropy)$|__(?i:i?startswith|i?endswith|i?contains|i?exact|in|i?regex|isnull|gt|gte|lt|lte)$`)

var (
	passwordSelector = regexp.MustCompile(`(?i)(^#|\[name=["']?|^input\[)[\w-]*pass(word|wd)?`)
	passwordUIWord   = regexp.MustCompile(`(?i)label|placeholder|field|input|type|hint|message|msg|error|reset|forgot|confirm|policy|strength|regex|pattern|(^|_)(min|max)(_|[A-Z]|$)|minlength|maxlength|length|visible|visibility|show|hide|toggle|icon|url|path|route|endpoint|changed|expired|hash|digest|salt|hmac|mandatory|disabled|enabled|missing|invalid|wrong|incorrect|not_|_not|unsupported|title|text|selector|class|id$|name$|key$|rule|valid|required|mismatch|weak|strong|placeholder|button|btn|link|tooltip|caption|heading|subtitle|desc|prompt|instruction|help|uppercase|lowercase|join|variable|nopassword|no_password|without`)
)

// hardcodedPassword: a literal assigned to a password-named key, or passed
// next to a password field selector. Human-chosen passwords are words, so
// randomness is not required; UI strings are filtered by shape.
// plainTextPassword: NuGet's ClearTextPassword and similar names say the
// value is the password itself, despite "text" in them.
var plainTextPassword = regexp.MustCompile(`(?i)^(?:clear|plain)[_\-]?text[_\-]?(?:password|passwd|pwd)$`)

var gitTokenUser = map[string]bool{"oauth2": true, "x-oauth-basic": true, "x-access-token": true, "gitlab-ci-token": true,
	"private-token": true, "x-token-auth": true, "oauth": true}

func hardcodedPassword(in Input) []Span {
	if in.Raw || in.Compare != "" {
		return nil
	}
	named := passwordName(in.Key) && !passwordAbout.MatchString(lastSegment(in.Key)) &&
		(!passwordUIWord.MatchString(in.Key) || plainTextPassword.MatchString(in.Key))
	if !named {
		for _, s := range in.Siblings {
			if passwordSelector.MatchString(s) {
				named = true
				break
			}
		}
	}
	if !named || notPasswordValue(in.Value, in.Key) || validatorMessage(in) || translationKey(in.Key) || countryCode(in) {
		return nil
	}
	if gitTokenUser[strings.ToLower(in.Value)] {
		// $auth['password'] === 'oauth2': the fixed user name a git host
		// takes in front of a token, compared or swapped, not a password
		return []Span{{Start: 0, End: len(in.Value), Secret: in.Value,
			Dropped: "a fixed user name git hosts take in front of a token (oauth2, x-access-token, gitlab-ci-token), not a password"}}
	}
	if !(passwordLike(in.Value) || codePassword(in) || envPassword(in) || gibberishPassword(in.Value) ||
		passwordOnlyName(in.Key) && (shortRandomPassword(in.Value) || gibberishUnderName(in.Value))) {
		// a literal under a password name that does not look like a
		// password (one character class, short, words): not reported, but
		// a red team still sees it with the reason
		if weakPasswordCandidate(in.Value, in.Key) {
			return []Span{{Start: 0, End: len(in.Value), Secret: in.Value,
				Dropped: "value under a password name does not look like a password (short, one character class or words); it may still be a weak real one"}}
		}
		return nil
	}
	// a PIN is digits; "pin" as a config option is not a password
	if k := strings.ToLower(lastSegment(in.Key)); k == "pin" && !allDigits(in.Value) {
		return nil
	}
	return []Span{{Start: 0, End: len(in.Value), Secret: in.Value}}
}

// validatorCall: schema-validation methods (zod, yup, joi, vee-validate)
// whose string argument is the message shown when the check fails:
// password: z.string().min(8, "At least 8 characters").
var validatorCall = map[string]bool{"min": true, "max": true, "length": true, "regex": true, "email": true,
	"url": true, "nonempty": true, "required": true, "matches": true, "refine": true, "superrefine": true,
	"test": true, "pattern": true, "minlength": true, "maxlength": true, "typeerror": true, "oneof": true}

// validatorMessage: the value is the error message of a validation rule on
// the password field, not the password.
func validatorMessage(in Input) bool {
	c := in.Call
	if i := strings.LastIndexByte(c, '.'); i >= 0 {
		c = c[i+1:]
	}
	c = strings.ToLower(c)
	if !validatorCall[c] {
		return false
	}
	return c != "oneof" || in.Arg >= 2
}

// translationKey: a key that is a phrase ("Enter password", "Repeat
// password") names a string in a translation table, and its value is the
// same phrase in another language.
func translationKey(key string) bool {
	return strings.Count(strings.TrimSpace(lastSegment(key)), " ") >= 1
}

// countryCode: PW is Palau in tables keyed by ISO country code: its
// dialling code ("680") or a phone number format ("$1 $2").
func countryCode(in Input) bool {
	return lastSegment(in.Key) == "PW" && (allDigits(in.Value) || strings.Contains(in.Value, "$"))
}

// weakPasswordCandidate: a plain literal that could be a weak password
// although passwordLike rejects it; code, references, identifiers and
// UI text are not.
// passwordOnlyName: the key is the word for a password and nothing else
// (password, passwd, PASS, db_password, prod.db.default.password), so the
// name alone says the value is one. Under such a name a value too short
// for any randomness test to speak is still the password, which is why
// password="ysho" and "passwd": "g74z" were reported nowhere: the shape
// tests all need six characters.
var passwordOnlyWord = regexp.MustCompile(`(?i)^(?:[a-z0-9]{1,24}[._\-]?)*(?:password|passwort|passwd|pwd|pass|passphrase)$`)

func passwordOnlyName(key string) bool {
	k := lastSegment(key)
	return passwordOnlyWord.MatchString(k) && !passwordUIWord.MatchString(k)
}

// shortRandomPassword: four or five characters that read as generated.
// Letters are judged by the same English bigram model the longer case
// uses; letters with digits need only three distinct characters, since a
// value that short has no statistics left to read.
func shortRandomPassword(v string) bool {
	if len(v) < 4 || len(v) > 5 {
		return false
	}
	var letters, digits int
	distinct := map[byte]bool{}
	for i := 0; i < len(v); i++ {
		c := v[i]
		distinct[c] = true
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			letters++
		case c >= '0' && c <= '9':
			digits++
		default:
			return false
		}
	}
	if letters == 0 || keyboardWalk(strings.ToLower(v)) || leetWord(v) {
		return false
	}
	if typeWords[strings.ToLower(v)] {
		return false // utf8, hex, ascii: an encoding named where a value goes
	}
	if digits == 0 {
		return gibberish(v)
	}
	return len(distinct) >= 3
}

func weakPasswordCandidate(v, key string) bool {
	if len(v) < 3 || len(v) > 64 || !isASCII(v) || strings.ContainsAny(v, "\n\t()[]{}<>") || strings.Contains(v, "://") {
		return false
	}
	if NotLiteral(v) || lowerCamel.MatchString(v) || leadingIdent.MatchString(v) || typeWords[strings.ToLower(v)] || kebabName(v) {
		return false
	}
	if strings.Trim(v, v[:1]) == "" {
		return false // *****, XXXXX: a mask
	}
	if l := strings.ToLower(v); strings.Contains(l, "pass") || strings.Contains(strings.ToLower(lastSegment(key)), l) {
		return false // the field's own name, not its value
	}
	return strings.Count(v, " ") <= 3
}

// notPasswordValue rejects values that are something else under a password
// name: the field name itself (api_password, test-user-password), the word
// "password" in another language, CLI flags, code fragments, references,
// e-mail addresses and templates.
func notPasswordValue(v, key string) bool {
	l := strings.ToLower(v)
	if fillerOnly(strings.ToLower(v)) || commonPassword[strings.ToLower(v)] {
		return true // SuperSecretPassword, useanypassword, 123456: example values
	}
	if prISO.MatchString(v) || (!envKey.MatchString(lastSegment(key)) && testPassword.MatchString(v)) {
		return true // a timestamp; test123, pass_2, mypass: fixture passwords
	}
	env := envKey.MatchString(lastSegment(key))
	if passwordTemplate.MatchString(v) || strayQuote(v) {
		return true
	}
	// the word "password" itself, in any language, is a label whatever the
	// key looks like: 'ALBUM_PASSWORD' => 'Wachtwoord' is a translation
	for _, w := range passwordWords {
		if l == w || strings.TrimPrefix(strings.TrimPrefix(l, "user"), "gebruiker") == w {
			return true
		}
	}
	if envAssignValue.MatchString(v) {
		return true // POSTGRES_DB=postgres: the next variable of a docker -e list
	}
	if hexNumber.MatchString(strings.TrimRight(v, ",;")) || strings.HasSuffix(v, ",") || strings.HasPrefix(v, `"$`) || strings.HasPrefix(v, `'$`) || validationRule.MatchString(v) {
		return true // 0x00000008, (a constant), password, (code), required|min:8 (a validation rule)
	}
	if strings.HasPrefix(v, "-") || (strings.HasPrefix(v, "@") && !env) || strings.HasPrefix(v, "<") || strings.HasPrefix(v, ":") || strings.HasSuffix(v, "-") ||
		strings.Contains(v, "->") || strings.Contains(v, `\x`) || strings.Contains(v, "::") || strings.HasPrefix(v, "###") {
		return true
	}
	if unattendPass[l] && strings.EqualFold(lastSegment(key), "pass") {
		return true // <settings pass="oobeSystem">: a Windows setup pass, not a password
	}
	for _, p := range []string{"env:", "file:", "fd:", "stdin", "vault:", "!vault", "secret:", "keyring:", "op://", "arn:aws:"} {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	// DB_PASSWORD=crapisecretpassword in an env file is a real (weak)
	// password; in code the same word is a field name or a test value
	if !envKey.MatchString(lastSegment(key)) {
		for _, w := range passwordWords {
			if strings.Contains(l, w) {
				return true
			}
		}
	}
	if upperSnake.MatchString(v) {
		return true // GITLAB_TOKEN: the name of a variable, not its value
	}
	return emailLike.MatchString(v) || kebabName(v)
}

// unattendPass: the configuration passes of a Windows answer file.
var unattendPass = map[string]bool{"windowspe": true, "offlineservicing": true, "generalize": true, "specialize": true,
	"auditsystem": true, "audituser": true, "oobesystem": true}

// testPassword: dictionary words of fixtures with an optional number.
// Default-account words (admin123, root, guest) are left out: a weak
// default password of a real account is a finding.
var testPassword = regexp.MustCompile(`(?i)^(?:test|tests|testing|pass|passw|password|passwd|pwd|my|mypass|mypassword|abc|demo|example|sample|dummy|foo|bar|hello|temp|new|old|another|invalid|wrong|bad|good|valid|correct|incorrect)[_\-.]?(?:pass|pwd|password)?[_\-.]?\d{0,8}[!.]?$`)

var envAssignValue = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+=`)

// validationRule: Laravel / Joi style rule strings (required|min:8|confirmed).
var validationRule = regexp.MustCompile(`^(?:required|nullable|sometimes|string|confirmed|min:\d+|max:\d+|between:[\d,]+)(?:\|[\w:,]+)+$`)

var upperSnake = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)

// passwordWords: the word in values that name a field or label one
// (English and common UI translations).
var passwordWords = []string{"password", "passwd", "passwort", "wachtwoord", "contraseña", "contrasena", "mot de passe", "motdepasse",
	"senha", "parola", "hasło", "haslo", "lösenord", "losenord", "adgangskode", "salasana", "jelszó", "heslo", "geslo", "lozinka",
	"şifre", "пароль", "密码", "パスワード", "비밀번호", "secret", "contrasenya", "wachtwoord", "kennwort",
	"wagwoord", "pasahitza", "pasvorto", "cyfrinair", "passord", "parool", "jelszo", "sifre", "contrasinal",
	"slaptažodis", "slaptazodis", "lykilorð", "katasandi", "kata sandi", "matkhau", "mật khẩu", "κωδικός", "סיסמה"}

// passwordTemplate: a template or a format where the password goes -
// %%PWD%%, %DB_PASS%, a strftime pattern (%M:%SZ) - not the password.
var passwordTemplate = regexp.MustCompile(`%%[A-Za-z_]+%%|%[A-Z_][A-Z0-9_]*%|%[a-zA-Z][:\-/T. ]?%[a-zA-Z]`)

// strayQuote: the value ends in a quote it never opened, so it is the tail
// of a sentence quoted around it ("Send me reset password instructions"),
// cut where a word happened to follow "password".
func strayQuote(v string) bool {
	for _, q := range []string{`"`, "'"} {
		if strings.HasSuffix(v, q) && strings.Count(v, q)%2 == 1 {
			return true
		}
	}
	return false
}

var emailLike = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)

var passwordHash = regexp.MustCompile(`^(?:\$(?:2[abxy]?|argon2(?:id|i|d)?|[1-7]|pbkdf2[\w-]*|scrypt|sha1|apr1|y|gy)\$|\{(?:SSHA|SHA|SMD5|MD5|CRYPT|SSHA256|SSHA512)\})`)

var hexDigest = regexp.MustCompile(`^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})$`)

var encryptedValue = regexp.MustCompile(`^(?:ENC\[|vault:v\d+:|\$ANSIBLE_VAULT|age1[a-z0-9]{20,}|-----BEGIN AGE|AQICAH|sops:|gAAAAA|Ag[A-D][A-Za-z0-9+/]{400}|\{?AQAAABAAAAA)`)

var (
	kebabWords = regexp.MustCompile(`^[a-z]+(?:[-_][a-z]+)+$`)
	typeWords  = map[string]bool{"base64": true, "base32": true, "base64url": true, "utf8": true, "utf-8": true, "latin1": true,
		"sha256": true, "sha512": true, "sha1": true, "md5": true, "hex": true, "string": true, "boolean": true, "number": true,
		"int32": true, "uint8": true, "uint32": true, "float64": true, "bcrypt": true, "argon2": true, "argon2id": true, "scrypt": true, "pbkdf2": true}
)

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 || s[i] < 0x20 {
			return false
		}
	}
	return true
}

func lastSegment(k string) string {
	if i := strings.LastIndexAny(k, "."); i >= 0 {
		return k[i+1:]
	}
	return k
}

func allDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

var envKey = regexp.MustCompile(`^[A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|_PASS|_PWD|PA?SS?(?:WD|WRD|WORD|WOD))$`)

// envPassword: a single-token literal under an UPPER_SNAKE password env key
// (DB_PASSWORD, POSTGRES_PASSWORD) is a real password whatever its shape;
// weak ones like "crapisecretpassword" are the common case in configs.
func envPassword(in Input) bool {
	if !envKey.MatchString(lastSegment(in.Key)) || passwordUIWord.MatchString(in.Key) {
		return false
	}
	v := in.Value
	if !isASCII(v) {
		return false // natural language (translated UI text has no spaces in CJK/Thai)
	}
	if len(v) < 6 || len(v) > 128 || strings.ContainsAny(v, " \t\n/()[]{}<>") || strings.HasPrefix(v, "$") ||
		strings.HasPrefix(v, "%") || NotLiteral(v) || passwordHash.MatchString(v) || encryptedValue.MatchString(v) ||
		kebabName(v) || leadingIdent.MatchString(v) {
		return false
	}
	switch strings.ToLower(v) {
	case "password", "changeme", "required", "optional", "secret", "true", "false", "null", "none", "undefined", "string":
		return false
	}
	return true
}

// gibberishPassword accepts a lower-case password made of letters that do
// not form words (xglqebnxux): its bigrams are those of random letters, not
// of English, so it is neither a field name nor a dictionary word.
func gibberishPassword(v string) bool {
	if len(v) < 6 || len(v) > 40 {
		return false
	}
	return gibberish(v) || kebabRandom(v)
}

// kebabRandom: a value shaped like a kebab- or snake-cased name whose
// letters are random under the same test the single-word case uses, so a
// generated password is told from a name. seh-pzhzujok and gug_xiqbinou
// are passwords; reset-password and content-type are names.
func kebabRandom(v string) bool {
	if !kebabWords.MatchString(v) {
		return false
	}
	return gibberish(kebabJoin.Replace(v))
}

// kebabName: a kebab- or snake-cased name, random ones excluded. Every
// test that refuses a value for being one of these names uses this, so a
// generated password is never refused for the shape of a name.
func kebabName(v string) bool {
	return kebabWords.MatchString(v) && !kebabRandom(v)
}

var kebabJoin = strings.NewReplacer("-", "", "_", "")

// gibberishToken: a generated secret of lower-case letters only
// (offrzufbgzahwqnfnnbrxukcyvzyiaii), which the digit-based randomness
// test cannot see, with or without the separators a generated key is
// grouped by (rklqjnqw-khrc-kdot-monl-jaejcjlgvhjw).
func gibberishToken(v string) bool {
	if len(v) < 16 || len(v) > 64 {
		return false
	}
	return gibberish(v) || kebabRandom(v)
}

// gibberish: letters with no word in them. A value of one case only is
// what the test is for, so an upper-case one is read in lower case: a
// base32 secret (a TOTP seed, an AWS secret in a commented-out profile)
// is as random as its lower-case twin, and an upper-case English word
// still scores as a word.
func gibberish(v string) bool { return gibberishAt(v, -3.8) }

// gibberishAt: the value is one run of letters of a single case whose
// transitions are less English-like than max says.
func gibberishAt(v string, max float64) bool {
	upper := false
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
			upper = true
		default:
			return false
		}
	}
	if upper {
		if strings.ToUpper(v) != v {
			return false // MixedCase is read by the character-class tests
		}
		v = strings.ToLower(v)
	}
	distinct := map[byte]bool{}
	for i := 0; i < len(v); i++ {
		distinct[v[i]] = true
	}
	if need := min(len(v)/2+1, 12); len(distinct) < need || keyboardWalk(v) {
		return false // aaaaaaaa, abcdefgh, asdfghjkl
	}
	return englishScore(v) < max
}

// gibberishUnderName: the same test, read against the looser threshold a
// name that is the word for a password earns. The English words a config
// writes under such a name - required, disabled, changeme, mypassword,
// unknown - score above -3.3, and the generated passwords that were
// reported nowhere (vburebav, wlyfufls, mlbbmimevm) score below it, so
// the name's own strength is what buys the difference. Anywhere the name
// says less, -3.8 still stands.
func gibberishUnderName(v string) bool {
	return len(v) >= 6 && len(v) <= 40 && gibberishAt(v, -3.3)
}

// englishScore is the mean log-probability (natural log) of the letter
// transitions of a lower-case word under an English bigram model: about
// about -3 for words, below -3.8 for random letters.
func englishScore(v string) float64 {
	sum := 0
	for i := 0; i+1 < len(v); i++ {
		sum += int(englishBigram[v[i]-'a'][v[i+1]-'a'])
	}
	return float64(sum) / 10 / float64(len(v)-1)
}

// keyboardWalk: a run of neighbouring keys or letters (qwerty, asdfgh, abcdef).
func keyboardWalk(v string) bool {
	for _, row := range []string{"qwertyuiop", "asdfghjkl", "zxcvbnm", "abcdefghijklmnopqrstuvwxyz"} {
		for i := 0; i+4 <= len(v); i++ {
			if strings.Contains(row, v[i:i+4]) {
				return true
			}
		}
	}
	return false
}

// codePassword accepts a lower-case password with a symbol (cackle!) when
// it is assigned in code to a key that is exactly a password name.
func codePassword(in Input) bool {
	k := strings.ToLower(lastSegment(in.Key))
	switch k {
	case "password", "passwd", "pwd", "pass", "passphrase", "db_password", "dbpassword":
	default:
		return false
	}
	v := in.Value
	if len(v) < 6 || len(v) > 64 || strings.ContainsAny(v, " \t\n/()[]{}") || strings.HasSuffix(v, ":") || NotLiteral(v) || passwordHash.MatchString(v) || encryptedValue.MatchString(v) {
		return false
	}
	var lo, other bool
	for _, c := range strings.TrimRight(v, ".,") {
		switch {
		case c >= 'a' && c <= 'z':
			lo = true
		case c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			return false // handled by passwordLike
		default:
			other = true
		}
	}
	return lo && other
}

// passwordLike: 6–64 characters, no spaces, at least two character classes,
// not a word that names the field itself, not a selector, URL or i18n key.
var (
	hexNumber  = regexp.MustCompile(`^0[xX][0-9a-fA-F]{1,16}$`)
	lowerCamel = regexp.MustCompile(`^[a-z]{2,}(?:[A-Z][a-z]{2,}){2,}$`)
)

// latinPassword: a short token with Latin-1/Latin Extended letters plus a
// digit and a symbol (Kläger7#x). Translated UI text has neither.
func latinPassword(v string) bool {
	if len(v) > 48 {
		return false
	}
	var di, sy, nonASCII bool
	for _, c := range v {
		switch {
		case c >= 0xC0 && c <= 0x17F && c != 0xD7 && c != 0xF7:
			nonASCII = true
		case c >= 0xA1 && c <= 0xBF || c == 0xD7 || c == 0xF7:
			// Latin-1 symbols a keyboard types (§ £ ° ¥ ¿ ×): a symbol
			// like any other in a password
			nonASCII, sy = true, true
		case c >= 0x80:
			return false
		case c >= '0' && c <= '9':
			di = true
		case c < 0x20:
			return false
		case !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'):
			sy = true
		}
	}
	return nonASCII && di && sy
}

func passwordLike(v string) bool {
	if len(v) < 6 || len(v) > 64 || strings.ContainsAny(v, " \t\n\x00/") {
		return false
	}
	if !isASCII(v) && !latinPassword(v) {
		return false // passwords in configs are ASCII; this is translated text
	}
	if hexNumber.MatchString(v) || lowerCamel.MatchString(v) {
		return false // 0x1F2E3D4C: a constant; resetUserCredentials: an identifier
	}
	l := strings.ToLower(v)
	if leadingIdent.MatchString(v) {
		return false // __esModule, $ref: identifiers
	}
	brackets := strings.ContainsAny(v, "()[]{}")
	if (brackets && (len(v) < 10 || codeShaped.MatchString(v) || unclosedBracket(v))) || strings.HasSuffix(v, ":") || strings.HasSuffix(v, ",") ||
		strings.Contains(v, "%s") || strings.Contains(v, "%v") || strings.Contains(v, "%d") {
		return false // code or a format string, not a literal password
	}
	if passwordHash.MatchString(v) || encryptedValue.MatchString(v) || hexDigest.MatchString(v) {
		return false // a stored hash or an encrypted value, not the password
	}
	if typeWords[l] || kebabName(v) {
		return false // a type name or an error code (operation-not-allowed)
	}
	if strings.Contains(l, "password") || strings.Contains(l, "passwd") || strings.HasPrefix(v, "#") || strings.HasPrefix(v, ".") ||
		strings.HasPrefix(v, "[") || strings.Contains(v, "://") || strings.Contains(v, "{{") || strings.Contains(v, "${") {
		return false
	}
	// i18n keys and constants: LOGIN.PASSWORD_HINT, auth.password.invalid
	if strings.Count(v, ".") >= 1 && strings.ToUpper(v) == v {
		return false
	}
	var up, lo, di, sy bool
	for _, c := range v {
		switch {
		case c >= 'A' && c <= 'Z':
			up = true
		case c >= 'a' && c <= 'z':
			lo = true
		case c >= '0' && c <= '9':
			di = true
		default:
			sy = true
		}
	}
	n := 0
	for _, b := range []bool{up, lo, di, sy} {
		if b {
			n++
		}
	}
	if brackets && n < 3 {
		return false // a bracket and one kind of letter reads as code
	}
	// a word with punctuation ("authentication.") is prose, not a password
	return n >= 2 && (di || up) && !NotLiteral(v)
}

// codeShaped: a value holding a bracket in the way code does - a call
// f(x) or f(), an index x[0] / x['k'], a placeholder {0} / {name}, an
// arrow or scope operator, or a value wrapped in brackets as a block.
// A password such as zqhnOmkgts(!)Chtiptcb or u]2DmhB}aN*z has none.
// unclosedBracket: an opening ( or [ never closed after it - code cut off
// where a raw-text reader stopped (forms.CharField(label=, Option[String).
func unclosedBracket(v string) bool {
	open := 0
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '(', '[':
			open++
		case ')', ']':
			if open > 0 {
				open--
			}
		}
	}
	return open > 0
}

var codeShaped = regexp.MustCompile(`\(\)|[A-Za-z_$][\w$.]*\([\w$.'"\s,]*\)|\[-?\d*\]|[A-Za-z_]\w*\[[\w+\-:.]*\]|\[['"]|\{\w*\}|=>|->|::|^[(\[{].*[)\]}]$`)

var (
	identPath  = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+(?:\(\))?$`)
	callExpr   = regexp.MustCompile(`^[A-Za-z_$][\w$.]*\(.*\)$`)
	varRef     = regexp.MustCompile(`^\$[A-Za-z_{(]|^%[A-Za-z_]+%$|\$\{|\$\(|^![A-Z_][A-Z0-9_]*(?::[^!]*)?!$|^![A-Z_][A-Z0-9_]*:`)
	pascalWord = regexp.MustCompile(`^(?:[A-Z][a-z]{2,}|[A-Z]{2,}(?:[a-z]{2,})?|[0-9]{1,4})+$`)
	camelWord  = regexp.MustCompile(`^[a-z]{2,}(?:[A-Z][a-z]{2,}|[A-Z]{2,}|[0-9]{1,4})+$`)
)

// NotLiteral reports values that are code or references, not data:
// variable references ($VAR, ${x}, %VAR%), identifier paths (a.b.c) and
// calls (f(x)).
func NotLiteral(v string) bool {
	return varRef.MatchString(v) || (identPath.MatchString(v) && !hasRandomSegment(v)) || callExpr.MatchString(v)
}

// hasRandomSegment: a dotted value with a long mixed-class segment is a
// token (v2.GqTZ….Bgkuc0…), not an identifier path (options.passphrase).
func hasRandomSegment(v string) bool {
	for _, seg := range strings.Split(strings.TrimSuffix(v, "()"), ".") {
		if len(seg) < 8 || (len(seg) < 12 && IdentifierLike(seg)) {
			continue
		}
		var up, lo, di bool
		for _, c := range seg {
			switch {
			case c >= 'A' && c <= 'Z':
				up = true
			case c >= 'a' && c <= 'z':
				lo = true
			case c >= '0' && c <= '9':
				di = true
			}
		}
		if up && lo && di {
			return true
		}
		// lower-case (or upper-case) with digits: random by its own alphabet
		if di && (lo != up) && len(seg) >= 16 && randomByP(seg) {
			return true
		}
	}
	return false
}

// IdentifierLike reports Pascal/camelCase words (FirebaseAppCheckProvider).
// Random keys are not made of words; human passwords can be, so this is
// used only for randomness tests, not for passwords.
func IdentifierLike(v string) bool {
	if camelWord.MatchString(v) {
		return true
	}
	if wordyIdent(v) {
		return true // ALICE_cf_brainpoolP192t1, BOB_wap-wsg-idm-ecid-wtls3_PUB
	}
	if snakeIdent.MatchString(v) && !hasRandomSegment(strings.ReplaceAll(v, "_", ".")) && !mixedSegment(v) {
		return true // ALICE_cf_sect163r2, MAX_RETRY_COUNT_2: names, not keys
	}
	// all-caps runs with digits (AB12CD34EF) are random keys, not words:
	// an identifier needs at least one capitalised word
	return pascalWord.MatchString(v) && capWord.MatchString(v)
}

var capWord = regexp.MustCompile(`[A-Z][a-z]{2,}`)

var snakeIdent = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,11}(?:_[A-Za-z0-9]{1,12}){2,}$`)

// prefixedToken: the vendor-token convention (ghp_, sk_, glpat-, shpat_):
// a short lower-case prefix, an optional environment word, then a long
// random body. It catches formats no rule knows. Hash-like and word-like
// bodies and asset/identifier prefixes are left out.
var prefixedRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_\-.])((?P<prefix>[a-z][a-z0-9]{1,7})[_-](?:(?:live|prod|test|dev|sk|pk|key|tok|api)[_-])?(?P<body>[A-Za-z0-9]{24,128}))(?:$|[^A-Za-z0-9_\-])`)

var nonTokenPrefix = map[string]bool{
	"css": true, "js": true, "main": true, "chunk": true, "sha": true, "sha1": true, "sha256": true, "sha512": true, "md5": true,
	"git": true, "uuid": true, "id": true, "data": true, "img": true, "icon": true, "font": true, "sku": true, "ver": true,
	"module": true, "style": true, "class": true, "comp": true, "app": true, "page": true, "src": true, "assets": true, "static": true,
	"build": true, "dist": true, "node": true, "npm": true, "hash": true, "file": true, "blob": true, "commit": true, "cache": true,
	"react": true, "vue": true, "ng": true, "el": true, "mat": true, "mui": true, "ant": true, "tw": true, "sc": true, "jss": true,
	// vendor object IDs follow the same convention but are not secrets
	"req": true, "msg": true, "toolu": true, "srvtoolu": true, "msgbatch": true, "evt": true, "ch": true, "cus": true,
	"pi": true, "pm": true, "seti": true, "txn": true, "sub": true, "si": true, "prod": true, "price": true, "in": true,
	"ii": true, "acct": true, "ba": true, "card": true, "re": true, "po": true, "tr": true, "py": true, "run": true,
	"thread": true, "asst": true, "step": true, "vs": true, "batch": true, "ft": true, "chatcmpl": true, "resp": true,
	"user": true, "usr": true, "org": true, "proj": true, "team": true, "ws": true, "cs": true, "cpn": true, "promo": true,
	"inv": true, "pl": true, "plan": true, "ord": true, "ses": true, "sess": true, "conv": true, "call": true, "item": true,
	// Vercel deployment, project and integration client IDs
	"dpl": true, "prj": true, "oac": true,
	"obj": true, "doc": true, "rec": true, "tbl": true, "fld": true, "att": true, "sha384": true, "sha224": true, "ha512": true, "a512": true,
}

// ulidBody: time-ordered IDs (01H…, Crockford base32) are identifiers.
var ulidBody = regexp.MustCompile(`^0[0-9A-HJKMNP-TV-Z]{2}`)

// checksummedPrefix: prefixes owned by detectors that validate a checksum.
// A token that failed there must not come back as an unknown format.
var checksummedPrefix = map[string]bool{"ghp": true, "gho": true, "ghu": true, "ghs": true, "ghr": true, "npm": true, "glsa": true}

func prefixedToken(in Input) []Span {
	var out []Span
	pi, bi := prefixedRe.SubexpIndex("prefix"), prefixedRe.SubexpIndex("body")
	for _, m := range prefixedRe.FindAllStringSubmatchIndex(in.Value, -1) {
		prefix := in.Value[m[2*pi]:m[2*pi+1]]
		body := in.Value[m[2*bi]:m[2*bi+1]]
		if checksummedPrefix[strings.ToLower(prefix)] {
			continue // a named detector with a checksum owns this prefix and decides
		}
		if nonTokenPrefix[prefix] || isHexish(strings.ToLower(body)) || !LooksRandom(body) || Entropy(body) < 4.0 || ulidBody.MatchString(body) {
			continue
		}
		if st := m[2]; st >= 3 && strings.HasPrefix(strings.ToLower(in.Value[st-3:st+len(prefix)]), "sha") {
			continue // tail of an SRI hash (sha512-…)
		}
		var up, lo, di int
		for _, c := range body {
			switch {
			case c >= 'A' && c <= 'Z':
				up++
			case c >= 'a' && c <= 'z':
				lo++
			case c >= '0' && c <= '9':
				di++
			}
		}
		if up < 3 || lo < 3 || (di < 1 && len(body) < 32) {
			continue // tokens are base62; words and ids are not
		}
		out = append(out, Span{Start: m[2], End: m[3], Secret: in.Value[m[2]:m[3]], Extra: map[string]string{"prefix": prefix}})
	}
	return out
}

// envFallback: process.env.SECRET || "literal". When the variable is unset
// (a forgotten deploy setting, a dev box) the literal is the real key.
var signingName = regexp.MustCompile(`(?i)jwt|session|sign|cookie|hmac|app_?key|secret_?key|encryption`)

func envFallback(in Input) []Span {
	if in.Raw || !strings.HasPrefix(in.Call, "env-fallback:") {
		return nil
	}
	name := strings.TrimPrefix(in.Call, "env-fallback:")
	u := strings.ToUpper(name)
	envSecret := false
	for _, suf := range []string{"_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_PASS", "_PWD", "_CREDENTIALS", "_DSN"} {
		if strings.HasSuffix(u, suf) && !strings.HasSuffix(u, "_PUBLIC_KEY") && !strings.HasSuffix(u, "PUBLISHABLE_KEY") {
			envSecret = true
		}
	}
	if !envSecret && !secretLikeKey(name) && !passwordName(name) {
		return nil
	}
	v := in.Value
	if len(v) < 3 || len(v) > 512 || strings.ContainsAny(v, "\n\x00") || NotLiteral(v) {
		return nil
	}
	switch strings.ToLower(v) {
	case "true", "false", "yes", "no", "on", "off", "null", "none", "nil", "undefined", "localhost", "disabled", "enabled":
		return nil // a setting, not a secret
	}
	// a weak fallback for a signing or session key is the finding itself
	// (anyone can forge tokens when the variable is unset); for other
	// names, placeholders are examples: ${DB_PASS:-secret}
	if !signingName.MatchString(name) {
		if l := strings.ToLower(v); isPlaceholderPassword(v) || strings.Contains(l, "default") || strings.Contains(l, "changeme") || strings.Contains(l, "your") {
			return nil
		}
	}
	if allDigits(v) && len(v) < 8 {
		return nil
	}
	// the variable's own name or another variable name as the fallback
	// (MAILER_PASSWORD || 'MAILER_PASSWORD'), a prompt ("Enter the bot
	// token: "), an LDAP filter ((uid=%(user)s))
	if strings.EqualFold(v, name) || upperSnake.MatchString(v) || strings.HasSuffix(strings.TrimSpace(v), ":") || strings.HasPrefix(v, "(") {
		return nil
	}
	return []Span{{Start: 0, End: len(v), Secret: v, Extra: map[string]string{"env": name}}}
}

func passwordCompare(in Input) []Span {
	if in.Raw || in.Compare == "" || !passwordName(in.Compare) {
		return nil
	}
	v := in.Value
	if len(v) < 4 || len(v) > 128 || strings.ContainsAny(v, " \n\x00") {
		return nil
	}
	switch strings.ToLower(v) {
	case "password", "text", "submit", "true", "false", "null", "undefined", "none", "string", "number", "object", "function":
		return nil
	}
	return []Span{{Start: 0, End: len(v), Secret: v}}
}

// mixedSegment: a snake_case part with upper, lower and digits inside
// (hLmwT4E) is random, not a word.
func mixedSegment(v string) bool {
	for _, seg := range strings.Split(v, "_") {
		var up, lo, di bool
		for i, c := range seg {
			up = up || (i > 0 && c >= 'A' && c <= 'Z')
			lo = lo || c >= 'a' && c <= 'z'
			di = di || c >= '0' && c <= '9'
		}
		if up && lo && di {
			return true
		}
	}
	return false
}

// wordyIdent: names made of words joined by separators, as in test vector
// files: an ALL-CAPS word then more (ALICE_cf_brainpoolP192t1), or three
// or more separators with at least two plain-word parts. Tokens shaped
// prefix + long body are not.
func wordyIdent(v string) bool {
	if prefixBody(v) || evenGroups(v) {
		return false // license keys: ACMX-A9HMXE9U-F2GFD5LM-...
	}
	parts := strings.FieldsFunc(v, func(r rune) bool { return r == '_' || r == '-' })
	if len(parts) < 2 {
		return false
	}
	allCaps := func(p string) bool {
		if len(p) < 3 {
			return false
		}
		for _, c := range p {
			if c < 'A' || c > 'Z' {
				return false
			}
		}
		return true
	}
	if allCaps(parts[0]) && len(v) <= 40 && strings.ContainsAny(v[len(parts[0]):], "abcdefghijklmnopqrstuvwxyz") {
		return true
	}
	if len(parts) >= 4 {
		for _, p := range parts {
			if len(p) >= 16 && mixedSegment(p) {
				return false // a long random run: a token with separators, not a name
			}
		}
		words := 0
		for _, p := range parts {
			if len(p) >= 3 && strings.Trim(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") == "" && strings.ToUpper(p) != p {
				words++
			}
		}
		return words >= 2
	}
	return false
}

// fillerWords make up example passwords: SuperSecretPassword,
// areallysecretpassword, useanypassword. A value made only of them is a
// placeholder; one with another word (crapisecretpassword) is not.
var fillerWords = []string{"password", "passwd", "pass", "pwd", "secret", "super", "my", "your", "some", "any", "use", "really",
	"a", "the", "test", "user", "strong", "very", "top", "db", "root", "admin", "new", "default", "example", "sample", "dummy",
	"change", "me", "this", "is", "not", "so", "to", "here", "put", "enter", "insert", "replace", "with", "real", "dev", "local"}

func fillerOnly(l string) bool {
	if len(l) < 6 || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz_-.") != "" {
		return false
	}
	l = strings.NewReplacer("_", "", "-", "", ".", "").Replace(l)
	if !strings.Contains(l, "pass") && !strings.Contains(l, "pwd") && !strings.Contains(l, "secret") {
		return false
	}
	// word break over the filler list
	ok := make([]bool, len(l)+1)
	ok[0] = true
	for i := 1; i <= len(l); i++ {
		for _, w := range fillerWords {
			if len(w) <= i && ok[i-len(w)] && l[i-len(w):i] == w {
				ok[i] = true
				break
			}
		}
	}
	return ok[len(l)]
}

// commonPassword: the most common passwords, used as examples in docs and
// issues (docker run -e MYSQL_ROOT_PASSWORD=123456).
var commonPassword = map[string]bool{"123456": true, "1234567": true, "12345678": true, "123456789": true, "1234567890": true,
	"password": true, "password1": true, "password123": true, "welcome": true, "welcome1": true, "qwerty": true, "qwerty123": true,
	"letmein": true, "changeme": true, "secret": true, "admin": true, "admin1": true, "root": true, "toor": true, "pass": true,
	"pass123": true, "test": true, "test1234": true, "postgres": true, "mysql": true, "example": true, "abc123": true, "111111": true,
	"000000": true, "iloveyou": true, "monkey": true, "dragon": true, "batman": true, "superman": true}
