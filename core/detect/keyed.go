package detect

import (
	"hash/fnv"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Keyword-matched providers (keyed_table.go): SaaS keys with no prefix of
// their own, found by the provider's name next to a token of the
// provider's alphabet and length.
//
// A value matches when its key, object path or call names the provider
// (pastebin_key = "..."), or, in plain text, when the provider's name
// stands at most 40 characters before the token. The token must also look
// random, so words, counters and repeated characters under such a name do
// not fire. Unverified matches are medium; a live check raises them.

type keyedProvider struct {
	id, provider string
	keywords     []string
	class        string // a character class, e.g. [0-9a-z]
	min, max     int
	// structured formats (keyed_complex_table.go): the token's own regexp,
	// a generated example, and the literal prefix that makes it standalone
	body, example, prefix string
}

// tokenRe is the token's regexp: the class and length, or its own body.
func (p keyedProvider) tokenRe() string {
	if p.body != "" {
		return "(?:" + p.body + ")"
	}
	if p.min == p.max {
		return p.class + "{" + strconv.Itoa(p.min) + "}"
	}
	return p.class + "{" + strconv.Itoa(p.min) + "," + strconv.Itoa(p.max) + "}"
}

func (p keyedProvider) detector() *Detector {
	if p.prefix != "" {
		return p.standalone()
	}
	var alts []string
	for _, k := range p.keywords {
		alts = append(alts, regexp.QuoteMeta(k))
	}
	near := regexp.MustCompile(`(?P<pre>[0-9A-Za-z]?)(?P<kw>(?i:` + strings.Join(alts, "|") + `))(?:.|[\n\r]){0,40}?(?:^|[^0-9A-Za-z_\-])(?P<secret>` + p.tokenRe() + `)(?:$|[^0-9A-Za-z_\-])`)
	kws := p.keywords
	name := keyedTitle(p.provider) + " credential"
	hashShaped := p.body == "" && strings.Trim(classChars(p.class), "0123456789abcdef") == "" && p.min == p.max && (p.min == 32 || p.min == 40 || p.min == 64)
	return &Detector{
		ID: p.id, Name: name, Kind: Secret, Severity: Medium, Keywords: kws,
		Source: "",
		// the provider's name in the same string: "pastebin key: <token>"
		Match: func(in Input) []Span {
			if hashShaped {
				return nil // 32/40/64 hex next to a vendor word is a commit or digest as often as a key: only a key name counts
			}
			var out []Span
			if info := reInfoFor(near); len(in.Value) < info.min || !info.req.allows(in.Value) {
				return nil
			}
			for _, m := range near.FindAllStringSubmatchIndex(in.Value, -1) {
				if !keywordStarts(in.Value, m[2], m[3], m[4]) {
					continue
				}
				sp := Span{Start: m[6], End: m[7], Secret: in.Value[m[6]:m[7]]}
				if keyedRandom(sp.Secret) && !hexDigestShaped(sp.Secret) {
					out = append(out, sp)
				}
			}
			return out
		},
		Examples: keyedExamples(p, hashShaped || hexDigestShaped(keyedExample(p))),
	}
}

// keywordStarts reports whether the provider name matched at kw starts a
// word: "demio_key", "x-demio", "myDemioKey", but not the letters of a
// random token ("…KDEMIOX…").
func keywordStarts(s string, pre, preEnd, kw int) bool {
	if pre == preEnd {
		return true
	}
	// camelCase only: a lower-case letter, then the name capitalised
	p, k := s[pre], s[kw]
	return p >= 'a' && p <= 'z' && k >= 'A' && k <= 'Z' && kw+1 < len(s) && s[kw+1] >= 'a' && s[kw+1] <= 'z'
}

// standalone: a format with a distinctive prefix, found anywhere (code,
// config, text) without the provider's name; the part after the prefix
// must look generated.
func (p keyedProvider) standalone() *Detector {
	re := regexp.MustCompile(`(?:^|[^0-9A-Za-z_\-])(?P<secret>` + p.tokenRe() + `)(?:$|[^0-9A-Za-z_\-])`)
	pre := p.prefix
	return &Detector{
		ID: p.id, Name: keyedTitle(p.provider) + " credential", Kind: Secret, Severity: High, Keywords: []string{strings.ToLower(pre)},
		Source: "",
		Match: func(in Input) []Span {
			var out []Span
			for _, sp := range regexSpans(re, in.Value) {
				rest := strings.TrimPrefix(sp.Secret, pre)
				if len(rest) < 12 || keyedRandom(rest) || randomByP(strings.Map(func(r rune) rune {
					if r == '.' || r == '-' || r == '_' {
						return -1
					}
					return r
				}, rest)) {
					out = append(out, sp)
				}
			}
			return out
		},
		Examples: []Example{{JS: `var t = "` + p.example + `";`, Want: p.example}},
	}
}

func keyedExamples(p keyedProvider, hashShaped bool) []Example {
	ex := []Example{{JS: `var ` + keyedVar(p.keywords[0]) + ` = "` + keyedExample(p) + `";`, Want: keyedExample(p)}}
	if !hashShaped {
		ex = append(ex, Example{JS: `var note = "` + p.keywords[0] + ` key: ` + keyedExample(p) + `";`, Want: keyedExample(p)})
	}
	return ex
}

// keyedByWord maps a lower-case word of a key name to the providers whose
// keyword it is; keyedContext uses it so one detector serves all of them.
var (
	keyedByWord   = map[string][]int{}
	keyedWhole    []*regexp.Regexp
	keyedMinLen   = 1 << 30
	keyedMaxLen   = 0
	keyedProvDets []*Detector
)

// keyedContext: a value whose key, path or call names a keyed provider
// (pastebin_key = "<token>"). The finding is reported under the
// provider's detector (Span.Extra["detector"]).
func keyedContext(in Input) []Span {
	if in.Raw {
		return nil
	}
	v := strings.TrimSpace(in.Value)
	if len(v) < keyedMinLen || len(v) > keyedMaxLen || (in.Key == "" && in.Path == "" && in.Call == "") {
		return nil
	}
	var out []Span
	var seen []int
	for _, field := range [3]string{in.Key, in.Path, in.Call} {
		for _, i := range keyedCandidates(field) {
			if slices.Contains(seen, i) {
				continue
			}
			seen = append(seen, i)
			if keyedWhole[i].MatchString(v) && keyedRandom(v) {
				st := strings.Index(in.Value, v)
				out = append(out, Span{Start: st, End: st + len(v), Secret: v, Extra: map[string]string{"detector": keyedProvDets[i].ID}})
			}
		}
	}
	if len(out) > 1 {
		out = out[:1] // one name, one provider
	}
	return out
}

var (
	keyedCands  = newNameCache[[]int](200000) // field -> the providers its words name
	keyedSquash = strings.NewReplacer("_", "", "-", "", ".", "")
)

// keyedCandidates returns the providers named by the words of a key, path
// or call. Key names repeat across a scan, so the answer is cached.
func keyedCandidates(field string) []int {
	if field == "" {
		return nil
	}
	return keyedCands.get(field, keyedCandidatesUncached)
}

func keyedCandidatesUncached(field string) []int {
	var out []int
	add := func(w string) {
		for _, i := range keyedByWord[w] {
			if !slices.Contains(out, i) {
				out = append(out, i)
			}
		}
	}
	ws := splitKeyWords(field)
	for j, w := range ws {
		add(w)
		if j+1 < len(ws) {
			add(w + ws[j+1]) // two words of one name (web + scraper)
		}
	}
	add(strings.ToLower(keyedSquash.Replace(field)))
	return out
}

// hexDigestShaped: lower-case hex of an MD5/SHA-1/SHA-256 length, which in
// text next to a vendor word is a commit or digest as often as a key.
func hexDigestShaped(v string) bool {
	return (len(v) == 32 || len(v) == 40 || len(v) == 64) && strings.Trim(v, "0123456789abcdef") == ""
}

// keyedRandom: a generated key, not a word, counter or hash of nothing.
func keyedRandom(v string) bool {
	if isHexish(v) && len(v) >= 32 {
		return !patternedHex(v) && !emptyDigest(v)
	}
	return strings.ContainsAny(v, "0123456789") && (randomByP(v) || randomByP(strings.ToLower(v)) || randomSegments(v)) && !IdentifierLike(v)
}

func keyedVar(kw string) string {
	return strings.NewReplacer(".", "_", "-", "_").Replace(kw) + "_api_key"
}

func keyedTitle(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// keyedExample makes a deterministic random-looking key in the class.
func keyedExample(p keyedProvider) string {
	if p.example != "" {
		return p.example
	}
	alpha := classChars(p.class)
	h := fnv.New32a()
	h.Write([]byte(p.id))
	seed := h.Sum32()
	ex := ""
	for i := uint32(0); i < 64; i++ {
		ex = fake(seed+i*7919, p.min, alpha)
		if keyedRandom(ex) {
			break
		}
	}
	return ex
}

// classChars expands a simple character class: [0-9a-zA-Z_-].
func classChars(c string) string {
	c = strings.TrimSuffix(strings.TrimPrefix(c, "["), "]")
	var b strings.Builder
	for i := 0; i < len(c); i++ {
		if i+2 < len(c) && c[i+1] == '-' {
			for x := c[i]; x <= c[i+2]; x++ {
				b.WriteByte(x)
			}
			i += 2
			continue
		}
		if c[i] == '\\' && i+1 < len(c) {
			i++
		}
		if c[i] != '-' && c[i] != '_' && c[i] != '.' && c[i] != '=' && c[i] != '+' && c[i] != '/' {
			b.WriteByte(c[i]) // keep examples free of separators
		}
	}
	return b.String()
}

func init() {
	for _, p := range append(append([]keyedProvider(nil), keyedProviders...), keyedComplex...) {
		if ByID(p.id) != nil {
			continue
		}
		whole, err := regexp.Compile(`^` + p.tokenRe() + `$`)
		if err != nil {
			continue
		}
		d := p.detector()
		Register(d)
		if p.prefix != "" {
			continue // standalone: not matched by key name
		}
		i := len(keyedProvDets)
		keyedProvDets = append(keyedProvDets, d)
		keyedWhole = append(keyedWhole, whole)
		lo, hi := p.min, p.max
		if p.body != "" {
			lo, hi = MinMatchLen(whole), 512
		}
		keyedMinLen, keyedMaxLen = min(keyedMinLen, lo), max(keyedMaxLen, hi)
		for _, k := range p.keywords {
			w := strings.NewReplacer("_", "", "-", "", ".", "").Replace(k)
			keyedByWord[w] = append(keyedByWord[w], i)
		}
	}
	ex := keyedExample(keyedProviders[0])
	Register(&Detector{
		ID: "keyed-provider", Name: "Provider key (named by its key)", Kind: Secret, Severity: Medium,
		Match:    keyedContext,
		Source:   "",
		Examples: []Example{{JS: `var ` + keyedVar(keyedProviders[0].keywords[0]) + ` = "` + ex + `";`, Want: ex}},
	})
}
