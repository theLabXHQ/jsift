package detect

import (
	"regexp"
	"strings"
)

// Values that are not credentials and are still a weakness when they are
// written into the source: a nonce and a salt have to be new for every
// request and every password, and one compiled into the program is the
// same for all of them. Both are sent or stored in the clear, so neither
// is reported as a secret; both are reported, with the reason, because a
// scanner that says nothing about them leaves the reader to find out
// that the replay protection is not there.

// replayName: the names under which a nonce is written.
var nonceName = regexp.MustCompile(`(?i)^(?:[a-z0-9]{1,16}[_\-]?)?(?:nonce|cnonce)$`)

// saltName: the names under which a salt is written. A "salt" that names
// a length, a rounds count or a column is not one.
var saltName = regexp.MustCompile(`(?i)^(?:[a-z0-9]{1,16}[_\-]?)?salt$`)

// replayValue: the shape of a generated nonce or salt: one opaque run of
// at least eight characters, no spaces, not a word, not a template.
var replayValue = regexp.MustCompile(`^[A-Za-z0-9+/=_\-]{8,256}$`)

// replayOK: the value is an opaque generated one, not a name, a flag, a
// template or a placeholder.
func replayOK(v string) bool {
	v = strings.TrimSpace(v)
	if !replayValue.MatchString(v) || NotLiteral(v) {
		return false
	}
	if allDigits(v) && len(v) < 8 {
		return false
	}
	// a word, an identifier or a kebab-cased name is a setting, not a
	// generated value: nonce: "strict-dynamic", salt: "default"
	if kebabName(v) || IdentifierLike(v) || lowerCamel.MatchString(v) {
		return false
	}
	return LooksRandom(v) || gibberish(v) || gibberishToken(v) || isHexish(v) && len(v) >= 8 || allDigits(v)
}

func replayConstant(in Input) []Span {
	if in.Raw || in.Compare != "" {
		return nil
	}
	k := lastSegment(in.Key)
	// both names end in "nonce" or "salt": test that before either regexp,
	// since this runs on every string a scan reads
	if !hasSuffixFold(k, "nonce") && !hasSuffixFold(k, "salt") {
		return nil
	}
	switch {
	case nonceName.MatchString(k), saltName.MatchString(k):
	default:
		return nil
	}
	if !replayOK(in.Value) {
		return nil
	}
	return []Span{{Start: 0, End: len(in.Value), Secret: strings.TrimSpace(in.Value),
		Extra: map[string]string{"what": replayWhat(k)}}}
}

func replayWhat(k string) string {
	if saltName.MatchString(k) {
		return "salt"
	}
	return "nonce"
}

func replayRefine(in Input, _ Span) (Kind, Severity, string) {
	if saltName.MatchString(lastSegment(in.Key)) {
		return Review, Low, "A salt written into the source is the same for every password it hashes, so one precomputed table breaks all of them. " +
			"It is not a secret: store it beside each hash, generated anew for each one."
	}
	return Review, Low, "A nonce written into the source is the same for every request, so the replay protection it exists for is not there: " +
		"a captured Digest or OAuth request, or a captured CSP script tag, can be replayed. Generate one per request."
}

// digestNonce: the nonce of a Digest or OAuth authorization header
// written into a string, where no key names it.
var digestNonce = regexp.MustCompile(`(?i)\b(?:o?auth_)?c?nonce\s*=\s*"([A-Za-z0-9+/=_\-]{8,256})"`)

func replayHeader(in Input) []Span {
	var out []Span
	for _, m := range digestNonce.FindAllStringSubmatchIndex(in.Value, -1) {
		v := in.Value[m[2]:m[3]]
		if !replayOK(v) {
			continue
		}
		out = append(out, Span{Start: m[2], End: m[3], Secret: v, Extra: map[string]string{"what": "nonce"}})
	}
	return out
}

func init() {
	Register(
		&Detector{
			ID: "hardcoded-nonce-or-salt", Name: "Nonce or salt written into the source", Kind: Review, Severity: Low,
			Match:  replayConstant,
			Refine: replayRefine,
			Redact: [2]int{4, 4},
			Source: "https://www.rfc-editor.org/rfc/rfc7616#section-3.3, https://www.rfc-editor.org/rfc/rfc8018#section-4.1",
			Examples: []Example{
				{`var o={nonce:"` + fake(921, 24, aB62) + `"}`, fake(921, 24, aB62)},
				{`var o={password_salt:"` + fake(922, 16, aHex) + `"}`, fake(922, 16, aHex)},
			},
			NotMatch: []string{`var o={nonce:"strict-dynamic"}`, `var o={salt_length:"16"}`},
		},
		&Detector{
			ID: "hardcoded-nonce-header", Name: "Nonce written into an authorization header", Kind: Review, Severity: Low,
			Keywords: []string{"nonce"},
			Match:    replayHeader,
			Refine: func(Input, Span) (Kind, Severity, string) {
				return Review, Low, "A Digest or OAuth nonce written into the source is the same for every request: the replay protection it exists for is not there."
			},
			Redact: [2]int{4, 4},
			Source: "https://www.rfc-editor.org/rfc/rfc7616#section-3.3",
			Examples: []Example{
				{`var h="WWW-Authenticate: Digest realm=\"acme\", nonce=\"` + fake(923, 20, aHex) + `\""`, fake(923, 20, aHex)},
			},
			NotMatch: []string{`var h="nonce=\"none\""`},
		},
	)
}

// hasSuffixFold is strings.HasSuffix ignoring ASCII case.
func hasSuffixFold(s, suf string) bool {
	return len(s) >= len(suf) && strings.EqualFold(s[len(s)-len(suf):], suf)
}
