package detect

import (
	"regexp"
	"strings"
)

// A short opaque value under a name that is a credential by itself.
// The randomness tests all need sixteen characters to say anything, so
// an eight- to fifteen-character value - "CLOUDFLARE_DNS_API_TOKEN":
// "467607fdacec", authCode = "b18dc90098" - was reported nowhere at all,
// and a value that short is exactly what a provider with a short token
// format and a fixture both carry. It is reported as suspicious, never as
// a confirmed secret: the name is the whole evidence, so the reader is
// told that and no more.

// shortUIWord: the name describes a credential rather than holding one -
// a label, a validation rule, a route - or names a thing beside it. The
// password sink's own list of these cannot be reused here: it ends in
// key$, because a label is named passwordKey, and every credential this
// detector reads is named something_key.
var shortUIWord = regexp.MustCompile(`(?i)label|placeholder|field|input|hint|message|msg|error|reset|forgot|confirm|policy|strength|regex|pattern|length|visible|visibility|show|hide|toggle|icon|url|path|route|endpoint|changed|expired|hash|digest|salt|hmac|mandatory|disabled|enabled|missing|invalid|wrong|incorrect|not_|_not|unsupported|title|text|selector|rule|valid|required|mismatch|weak|button|btn|link|tooltip|caption|heading|subtitle|desc|prompt|instruction|help|uppercase|lowercase|join|variable|name$|id$`)

// groupName: the value names a key's parameters rather than being one.
// A named Diffie-Hellman group, an elliptic curve or a key length is
// written where a key's name goes - PrivateKey = "ffdhe2048-1",
// "secp256k1", "modp1536" - and carries a token's alphabet and no
// English words to refuse it with. A key size is the tell: no generated
// value of eight to fifteen characters spells one.
var groupName = regexp.MustCompile(`(?i)ffdhe|modp|secp|sect|brainpool|prime[0-9]|curve|ed25519|x25519|nistp|\b(?:512|768|1024|1536|2048|3072|4096|6144|8192)\b`)

// shortValueRe: one opaque run, no spaces or punctuation beyond what a
// token carries.
var shortValueRe = regexp.MustCompile(`^[A-Za-z0-9+/=_\-]{8,15}$`)

// shortDate: a date, a time or a version, which wear a token's alphabet.
var shortDate = regexp.MustCompile(`^(?:19|20)\d{2}[-_]?(?:0\d|1[0-2])[-_]?(?:[0-2]\d|3[01])|^v?\d+[._]\d+[._]\d+`)

func shortCredentialValue(in Input) []Span {
	if in.Raw || in.Compare != "" {
		return nil
	}
	key := in.Key
	if key == "" {
		return nil
	}
	// the name must be a credential by itself: a bare "key" or "api", a
	// name ending in Id, and the documentation fields are not
	if !strongKeyWord(key) || bannedKey(key) || idSuffix.MatchString(key) ||
		docField[strings.ToLower(lastSegment(key))] || shortUIWord.MatchString(key) {
		return nil
	}
	v := strings.TrimSpace(in.Value)
	if !shortValueRe.MatchString(v) || NotLiteral(v) || shortDate.MatchString(v) {
		return nil
	}
	if strings.HasPrefix(v, "0x") || strings.HasPrefix(v, "0X") || strings.HasPrefix(v, "-0x") {
		return nil // a number literal: a syscall constant, a mask, an address
	}
	// a value that names a credential, an algorithm or a method is the
	// word for the thing, not the thing: "s3krit-password", "HMAC-SHA1",
	// "sha256_password", "scram-sha-256"
	if strongKeyWord(v) || algorithmName.MatchString(v) || kebabName(v) && !kebabRandom(v) ||
		groupName.MatchString(v) {
		return nil
	}
	if !shortOpaque(v) {
		return nil
	}
	return []Span{{Start: 0, End: len(in.Value), Secret: v}}
}

// shortOpaque: the value is generated rather than written by a person.
// Hex and digits are read as they are; letters have to fail the English
// bigram model, as a generated password does, so a word under a
// credential name ("disabled", "readonly", "SUCCESS") is not one.
func shortOpaque(v string) bool {
	distinct := map[byte]bool{}
	var upper, lower, digit, other int
	for i := 0; i < len(v); i++ {
		c := v[i]
		distinct[c] = true
		switch {
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= 'a' && c <= 'z':
			lower++
		case c >= '0' && c <= '9':
			digit++
		default:
			other++
		}
	}
	if len(distinct) < 6 || keyboardWalk(strings.ToLower(v)) || patternedHex(strings.ToLower(v)) {
		return false
	}
	if leetWord(v) || wordWithDigits(v) || digitRun(v) {
		return false
	}
	switch {
	case digit == len(v):
		return len(v) >= 12 // a short number is a count, an id or a port
	case upper+lower == len(v):
		// letters only: the same test a generated password gets, read
		// against the threshold a name that is a credential by itself
		// earns, since this detector fires on no other name
		return gibberishAt(v, -3.3)
	case other > 0:
		// a token's own punctuation is only evidence with letters and
		// digits around it, or with a random word in every part
		// (consumer_key = "hyumrtrl_qzy")
		return upper+lower > 0 && digit > 0 || kebabRandom(v)
	default:
		return true // hex, or letters and digits mixed
	}
}

func init() {
	Register(&Detector{
		ID: "short-credential-value", Name: "Short value under a credential name", Kind: Suspicious, Severity: Low,
		Match:  shortCredentialValue,
		Redact: [2]int{2, 2},
		CheckNote: "Eight to fifteen characters: too short for the randomness tests to say anything, so the name is the whole evidence. " +
			"Providers with short token formats and test fixtures both look like this.",
		Source: "https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/detectors/generics/generic_high_entropy_secret",
		Examples: []Example{
			{`var o={CLOUDFLARE_DNS_API_TOKEN:"467607fdacec"}`, "467607fdacec"},
			{`const authCode="b18dc90098"`, "b18dc90098"},
		},
		NotMatch: []string{`var o={authToken:"disabled"}`, `var o={api_token:"2024-01-01"}`, `var o={client_secret:"aaaaaaaaaa"}`},
	})
}

// leetUnsub turns the digits and symbols a fixture writes letters as
// back into those letters.
var leetUnsub = strings.NewReplacer(
	"0", "o", "1", "l", "3", "e", "4", "a", "5", "s", "7", "t", "8", "b", "9", "g",
	"@", "a", "$", "s", "!", "i", "+", "t", "|", "l")

// leetWord: the value is an English word with digits and symbols written
// for letters - n3wt0k3n, p4ssw0rd, s3cr3t. A value that short cannot be
// told from a generated one by its statistics, so the one thing that
// still separates them is whether it reads as a word once the
// substitutions are undone.
func leetWord(v string) bool {
	if len(v) < 5 || len(v) > 16 {
		return false
	}
	w := leetUnsub.Replace(strings.ToLower(v))
	for i := 0; i < len(w); i++ {
		if w[i] < 'a' || w[i] > 'z' {
			return false
		}
	}
	return englishScore(w) >= -3.8
}

// algorithmName: the name of an algorithm or an auth method, which wears
// a token's alphabet and is written where a credential would be.
var algorithmName = regexp.MustCompile(`(?i)\b(?:sha[0-9]{0,3}|md5|hmac|aes|rsa|ecdsa|ed25519|scram|bcrypt|argon2|pbkdf2|plain|digest|ntlm|gssapi|negotiate|bearer|basic|none)\b`)

// wordWithDigits: a word (or a run of words) with digits and separators
// written around it - "etcd-cluster-01", "n8n_user", "refresh_token1",
// "LET_ME_IN-1", "password123". A generated value has no word in it; a
// fixture is a word that someone numbered.
func wordWithDigits(v string) bool {
	if isHexish(strings.ToLower(v)) {
		return false // a-f are a hex alphabet, not letters that spell
	}
	var letters strings.Builder
	digits := 0
	for i := 0; i < len(v); i++ {
		c := v[i] | 0x20
		switch {
		case c >= 'a' && c <= 'z':
			letters.WriteByte(c)
		case c >= '0' && c <= '9':
			digits++
		}
	}
	w := letters.String()
	if len(w) < 4 || digits == 0 {
		return false // letters alone are judged by the letters test
	}
	return englishScore(w) >= -3.8
}

// digitRun: a counting run of five digits or more, up or down, which is
// what a fixture number looks like (123456, 0987654321).
func digitRun(v string) bool {
	run, step := 1, 0
	for i := 1; i < len(v); i++ {
		a, b := v[i-1], v[i]
		if a < '0' || a > '9' || b < '0' || b > '9' {
			run, step = 1, 0
			continue
		}
		d := int(b) - int(a)
		if (d == 1 || d == -1) && (step == 0 || step == d) {
			run, step = run+1, d
			if run >= 5 {
				return true
			}
			continue
		}
		run, step = 1, 0
	}
	return false
}
