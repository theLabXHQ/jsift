package detect

import (
	"regexp"
	"strings"
)

// ---- Twilio Account SID ----

// twilioSID: AC and 32 hex digits. It is not a secret - Twilio prints it
// in its console - but it is the username half of the Basic credential
// its auth token completes, so a repository that ships one says which
// account to try that token against.
var twilioSIDRe = boundary(`AC[0-9a-f]{32}`)

var exTwilioSID = "AC" + fake(915, 32, aHex)

func init() {
	Register(&Detector{
		ID: "twilio-account-sid", Name: "Twilio Account SID", Kind: Review, Severity: Low,
		Keywords: []string{"AC"},
		Pattern:  Compiled(twilioSIDRe),
		Redact:   [2]int{6, 4},
		CheckNote: "The username half of Twilio's Basic credential: with the account's auth token (32 hex, often beside it) it sends messages and reads call logs, " +
			"billed to the account.",
		Source:   "https://www.twilio.com/docs/glossary/what-is-a-sid",
		Examples: []Example{{`var c={accountSid:"` + exTwilioSID + `"}`, exTwilioSID}},
		NotMatch: []string{"AC1234", "ACZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"},
	})
}

// ---- NTLM messages ----

// ntlmRe: a base64 NTLM message. Every one of the three begins with the
// signature "NTLMSSP\0", whose base64 is TlRMTVNTUAA, and the byte after
// it is the message type: 1 a client negotiate, 2 the server challenge,
// 3 the client response, which carries the NT and LM responses - the
// hashes an offline cracker takes.
var ntlmRe = regexp.MustCompile(`TlRMTVNTUAA[BCD][A-Za-z0-9+/]{16,1000}={0,2}`)

var ntlmType = map[byte]string{
	'B': "type 1 (client negotiate): names the client's domain and workstation",
	'C': "type 2 (server challenge): names the server's domain, computer and DNS names, and carries the 8-byte challenge an NTLM relay or an offline crack needs",
	'D': "type 3 (client response): carries the NT and LM responses, which an offline cracker takes the account's password from, and the user and domain they belong to",
}

func ntlmMatch(in Input) []Span {
	out := regexSpans(ntlmRe, in.Value)
	for i := range out {
		v := out[i].Secret
		out[i].Extra = map[string]string{"message": ntlmType[v[11]]}
	}
	return out
}

var exNTLM = "TlRMTVNTUAAD" + fake(916, 120, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")

func init() {
	Register(&Detector{
		ID: "ntlm-message", Name: "NTLM authentication message", Kind: Review, Severity: Medium,
		Keywords: []string{"tlrmtvntuaa"},
		Match:    ntlmMatch,
		Redact:   [2]int{12, 4},
		CheckNote: "A captured NTLM exchange. A type 3 message carries the account's NT and LM responses, which crack offline to the password; " +
			"a type 2 carries the server challenge and names the domain and the computer.",
		Source: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/b34032e5-3aae-4bc6-84c3-c6d80eadf7f2",
		Examples: []Example{
			{`var h="WWW-Authenticate: NTLM ` + exNTLM + `"`, exNTLM},
		},
		NotMatch: []string{"TlRMTVNTUAAD", "VGhpcyBpcyBub3QgTlRMTSBhdCBhbGw="},
	})
}

// ---- a token sent as a bearer credential ----

// bearerRe: the value a request sends after the Bearer scheme. The scheme
// word is the evidence: whatever follows it in an Authorization header is
// what the server accepts as the caller's credential, whether or not the
// value's own shape says which service issued it.
var bearerRe = regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9\-._~+/]{12,900}={0,2})`)

// bearerWord: the words a template puts where the token goes.
var bearerWord = regexp.MustCompile(`(?i)^(?:your|my|the|an?|some|example|sample|test|dummy|fake|valid|invalid|insert|replace|changeme|placeholder|redacted|removed|hidden|xxx+|abc+|foo|bar|baz|token|access|api|auth|secret|key|credential|jwt|oauth)(?:[_\-.]?(?:token|key|secret|here|value|goes|string|jwt|access|auth|id))*$`)

func bearerMatch(in Input) []Span {
	var out []Span
	for _, m := range bearerRe.FindAllStringSubmatchIndex(in.Value, -1) {
		v := in.Value[m[2]:m[3]]
		if !bearerToken(v) {
			continue
		}
		out = append(out, Span{Start: m[2], End: m[3], Secret: v})
	}
	return out
}

// bearerToken: the value reads as a token and not as the word a document
// wrote where one goes. A JWT header is accepted on its own prefix,
// because eyJ is base64url of {", which no English word spells; anything
// else has to read as random.
func bearerToken(v string) bool {
	switch {
	case bearerWord.MatchString(v), NotLiteral(v), IdentifierLike(v), kebabName(v):
		return false
	case strings.HasPrefix(v, "eyJ"):
		return true
	}
	return LooksRandom(v)
}

var exBearer = fake(917, 40, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")

func init() {
	Register(&Detector{
		ID: "bearer-token", Name: "Token sent as a bearer credential", Kind: Suspicious, Severity: Medium,
		Keywords: []string{"bearer"},
		Match:    bearerMatch,
		Redact:   [2]int{4, 4},
		CheckNote: "Whatever follows the Bearer scheme is what the server accepts as the caller: the token's own shape does not say which service issued it, " +
			"so which API it opens has to be read from the call around it.",
		Source: "https://datatracker.ietf.org/doc/html/rfc6750#section-2.1",
		Examples: []Example{
			{`var h={Authorization:"Bearer ` + exBearer + `"};`, exBearer},
			{`req.Header.Set("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9")`, "eyJhbGciOiJIUzI1NiJ9"},
		},
		NotMatch: []string{
			`var h={Authorization:"Bearer YOUR_TOKEN_HERE"};`,
			`var h={Authorization:"Bearer "+accessToken};`,
			`var h={Authorization:"Bearer access-token"};`,
		},
	})
}
