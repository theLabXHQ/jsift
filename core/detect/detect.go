// Package detect holds jsift's detectors: data plus small code. Detectors
// run on strings recovered from JavaScript (package jsstr), not on raw text.
//
// Token formats come from provider documentation (see each detector's
// Source). No rules or code are copied from other scanners.
package detect

import (
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"sync"

	"github.com/theLabXHQ/jsift/core/rx"
)

// Kind says what a match means.
type Kind string

const (
	Secret         Kind = "secret"           // grants access
	PublicByDesign Kind = "public-by-design" // meant to ship in client code
	Review         Kind = "review"           // shipped, but may be over-privileged
	Suspicious     Kind = "suspicious"       // generic match with context, not confirmed
)

// Severity of a finding.
type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Info     Severity = "info"
)

// Rank orders severities, higher is worse.
func (s Severity) Rank() int {
	switch s {
	case Critical:
		return 5
	case High:
		return 4
	case Medium:
		return 3
	case Low:
		return 2
	case Info:
		return 1
	}
	return 0
}

// Span is a match inside a string. Secret is the part that is the
// credential itself (it may be narrower than the whole match).
type Span struct {
	Start, End int
	Secret     string
	// Extra holds decoded facts for the report, e.g. "aws_account": "1234".
	Extra map[string]string
	// Dropped, when set, says why the candidate cannot be a working
	// secret although it has the format's shape (a structure the format
	// forbids). The finding is listed with this reason at info, as a
	// failed checksum is.
	Dropped string
}

// Input is what a detector sees: one recovered string and its context.
type Input struct {
	Value string
	Key   string // variable / property / header name
	Path  string
	Call  string
	// Raw is true when the string is a slice of raw text rather than a
	// recovered JS string (no context available).
	Raw bool
	// Arg is the value's 1-based position among the call's arguments (0:
	// none); Siblings are the call's other constant string arguments.
	Arg      int
	Siblings []string
	// Compare names what the value is compared with (=== / ==).
	Compare string
	// Method and Body describe the request when the value is the URL
	// argument of a request call: the HTTP method and the body or query
	// field names given as an object literal in the call.
	Method string
	Body   []string
	// Tail: the value is the constant end of a concatenation that is
	// also seen whole ("/users/" + id + "/roles" gives "/roles").
	Tail bool

	lower string // lower-cased Value, computed once
	ctx   string // lower-cased "key path call", computed once
}

// Lower returns the lower-cased value, computed once per input.
// context is the lower-cased "key path call": the value RunGated
// stored, or computed when a detector runs outside it.
func (in Input) context() string {
	if in.ctx != "" {
		return in.ctx
	}
	return strings.ToLower(in.Key + " " + in.Path + " " + in.Call)
}

func (in *Input) Lower() string {
	if in.lower == "" && in.Value != "" {
		in.lower = strings.ToLower(in.Value)
	}
	return in.lower
}

// Example is a JS snippet that must produce a finding with this secret.
type Example struct {
	JS   string
	Want string // the expected secret value
}

// Detector describes one kind of secret.
type Detector struct {
	ID       string   // "stripe-secret-key"
	Name     string   // "Stripe secret key"
	Kind     Kind     // what a match is
	Severity Severity // default severity for Kind
	// Keywords gate the detector: at least one must occur in the string
	// (case-insensitive). Empty means always run.
	Keywords []string
	// Pattern is used when Match is nil. If the pattern has a group named
	// "secret", that group is the credential.
	Pattern *Re
	// Match finds candidates; used instead of Pattern when set.
	Match func(in Input) []Span
	// Checksum validates a candidate offline. Nil when the format has none.
	Checksum func(secret string) bool
	// ChecksumSoft lists prefixes whose checksum is not always present:
	// a failure there only lowers confidence. Elsewhere it drops the match.
	ChecksumSoft []string
	// Context lists key names (lower case substrings) that raise
	// confidence; for generic detectors they are required.
	Context []string
	// Refine adjusts kind and severity for one match using its context,
	// e.g. an Algolia key named "admin". Returns note text too.
	Refine func(in Input, sp Span) (Kind, Severity, string)
	// Redact keeps this many characters at the start and end.
	Redact [2]int
	// CheckNote tells what to check for public-by-design and review kinds.
	CheckNote string
	// Source is the provider documentation for the format.
	Source string
	// Examples must match; NotMatch must not. Tests are generated from them.
	Examples []Example
	NotMatch []string
	// Strict requires the token to stand alone: the whole value, or set off
	// by quotes, whitespace or = : , ; & ? ( ) [ ] { } < > |. For weak
	// prefixes (6L, EAA, pub, sk_) that otherwise fire inside base64 blobs.
	Strict bool
	// CtxKeywords: the keyword gate also passes when a keyword is in the
	// string's key, path or call (rules written for "name = value" lines).
	CtxKeywords bool
	// Pair finds, in the source around a match at offset at, the second
	// value its provider's check needs (an application ID next to the key).
	Pair func(src []byte, at int, secret string) string

	lowerKW []string
}

// Run applies the detector to one input.
func (d *Detector) Run(in *Input) []Span {
	if len(d.Keywords) > 0 {
		low := in.Lower()
		hit := false
		for _, k := range d.lowerKW {
			if strings.Contains(low, k) {
				hit = true
				break
			}
		}
		if !hit {
			return nil
		}
		// Large raw text: run the matcher only on windows around keywords.
		if len(in.Value) > RawWindow*4 {
			return d.runWindows(in, low)
		}
	}
	var spans []Span
	if d.Match != nil {
		spans = d.Match(*in)
	} else if d.Pattern != nil {
		spans = regexSpans(d.Pattern.Get(), in.Value)
	}
	if d.Strict {
		spans = standalone(in.Value, spans)
	}
	return spans
}

func isDelim(c byte) bool {
	switch c {
	case '"', '\'', '`', ' ', '\t', '\n', '\r', '=', ':', ',', ';', '&', '?', '(', ')', '[', ']', '{', '}', '<', '>', '|':
		return true
	}
	return false
}

// standalone keeps spans delimited like a whole token, and not sitting in
// a block of random text (a base64 or random blob that happens to contain
// a token-shaped run).
func standalone(v string, spans []Span) []Span {
	out := spans[:0]
	for _, sp := range spans {
		if (sp.Start == 0 || isDelim(v[sp.Start-1])) && (sp.End >= len(v) || isDelim(v[sp.End])) && !randomBlock(v, sp) {
			out = append(out, sp)
		}
	}
	return out
}

// randomBlock: the text around a span (outside it) is dense random
// characters: almost only letters, digits and spaces, with near-random
// entropy. Code has punctuation; prose has word-level entropy (~4.2).
func randomBlock(v string, sp Span) bool {
	const w = 128
	lo, hi := sp.Start-w, sp.End+w
	if lo < 0 {
		lo = 0
	}
	if hi > len(v) {
		hi = len(v)
	}
	ctx := v[lo:sp.Start] + v[sp.End:hi]
	if len(ctx) < 96 {
		return false
	}
	alnum := 0
	for i := 0; i < len(ctx); i++ {
		c := ctx[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ' ' || c == '+' || c == '/' {
			alnum++
		}
	}
	return alnum*100 >= len(ctx)*97 && Entropy(ctx) >= 5.3
}

// RawWindow is the context kept on each side of a keyword in raw text.
const RawWindow = 512

func (d *Detector) runWindows(in *Input, low string) []Span {
	var out []Span
	seen := map[[2]int]bool{}
	after := RawWindow * 2
	if d.ID == "private-key" || d.ID == "onepassword-service-account" {
		after = RawWindow * 64 // PEM keys (post-quantum keys are ~4 KB), ops_ blobs
	}
	if d.ID == "jwt" {
		after = RawWindow * 8 // an RS512 ID token with rich claims passes 1 KB; a cut one loses its signature
	}
	for _, k := range d.lowerKW {
		// windows around each hit; overlapping ones are merged, so a match
		// that crosses where one window would end is never cut in two
		start, end := -1, -1
		flush := func() {
			if start < 0 || start >= end {
				return
			}
			sub := Input{Value: in.Value[start:end], Raw: in.Raw, Key: in.Key, Path: in.Path, Call: in.Call, Arg: in.Arg, Siblings: in.Siblings, Compare: in.Compare}
			var spans []Span
			if d.Match != nil {
				spans = d.Match(sub)
			} else if d.Pattern != nil {
				spans = regexSpans(d.Pattern.Get(), sub.Value)
			}
			if d.Strict {
				spans = standalone(sub.Value, spans)
			}
			for _, sp := range spans {
				sp.Start += start
				sp.End += start
				key := [2]int{sp.Start, sp.End}
				if !seen[key] {
					seen[key] = true
					out = append(out, sp)
				}
			}
		}
		for i := 0; i < len(low); {
			j := strings.Index(low[i:], k)
			if j < 0 {
				break
			}
			pos := i + j
			i = pos + len(k)
			ws, we := pos-RawWindow, pos+len(k)+after
			if ws < 0 {
				ws = 0
			}
			if we > len(in.Value) {
				we = len(in.Value)
			}
			if start >= 0 && ws <= end {
				if we > end {
					end = we
				}
				continue
			}
			flush()
			start, end = ws, we
		}
		flush()
	}
	return out
}

func regexSpans(re *regexp.Regexp, s string) []Span {
	// one map lookup for both prefilters: the minimum match length and the
	// required literal/class run (this is the hottest path in a scan).
	info := reInfoFor(re)
	if len(s) < info.min || !info.req.allows(s) {
		return nil // too short, or no run the pattern needs: skip the regexp engine
	}
	var r rx.Regexp = re
	if a := alt.Load(); a != nil {
		if p := a.pick(re); p != nil {
			r = p
		}
	}
	if info.lead != nil {
		if info.fast != nil && r == rx.Regexp(re) {
			return info.fast.spans(s, info.lead)
		}
		return delimitedSpans(r, s, info.lead)
	}
	return spansOf(r, s)
}

// delimFast runs a delimited pattern whose secret opens with a fixed
// literal (sk_live_, ghp_, xoxb-, AKIA) without its leading alternation:
// a pattern that starts (?:^|[^class]) has no literal prefix the regexp
// engine can skip ahead with, so it was tried at every byte. Here
// strings.Index finds each place the literal starts, the byte in front
// is tested against the leading class, and the rest - the secret and the
// trailing delimiter - runs anchored at that place. The spans are the
// ones delimitedSpans returns: the same starts are tried in the same
// order, the same sub-pattern decides each, and the search resumes from
// the end of each secret as it does there.
type delimFast struct {
	head  string   // the one opening, or "" when there are several
	heads []string // every opening of the secret, when several
	first [256]bool
	anch  *regexp.Regexp // ^(?P<secret>...)(?:$|[^class])
	idx   int
}

// next returns the first place at or after pos where an opening of the
// secret starts, or -1.
func (f *delimFast) next(s string, pos int) int {
	if f.head != "" {
		if j := strings.Index(s[pos:], f.head); j >= 0 {
			return pos + j
		}
		return -1
	}
	for i := pos; i < len(s); i++ {
		if !f.first[s[i]] {
			continue
		}
		for _, h := range f.heads {
			if strings.HasPrefix(s[i:], h) {
				return i
			}
		}
	}
	return -1
}

func (f *delimFast) spans(s string, lead func(byte) bool) []Span {
	var out []Span
	for pos := 0; pos < len(s); {
		p := f.next(s, pos)
		if p < 0 {
			break
		}
		if p > 0 && !lead(s[p-1]) {
			pos = p + 1
			continue
		}
		m := f.anch.FindStringSubmatchIndex(s[p:])
		if m == nil || m[2*f.idx] < 0 {
			pos = p + 1
			continue
		}
		st, en := p+m[2*f.idx], p+m[2*f.idx+1]
		out = append(out, Span{Start: st, End: en, Secret: s[st:en]})
		if en <= p {
			en = p + 1
		}
		pos = en
	}
	return out
}

// delimitedFast builds the fast path for re, or nil when the secret does
// not open with a case-sensitive literal of 3+ bytes, or when anything in
// it depends on the text before the secret (\b, ^, lookaround-like
// empty-width assertions), which an anchored run on a slice would
// answer differently.
func delimitedFast(re *regexp.Regexp) *delimFast {
	t, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil || t.Op != syntax.OpConcat || len(t.Sub) < 2 {
		return nil
	}
	c := t.Sub[1]
	if c.Op != syntax.OpCapture || c.Name != "secret" || hasEmptyWidth(c) {
		return nil
	}
	heads := openings(c.Sub[0])
	if len(heads) == 0 {
		return nil
	}
	for _, h := range heads {
		if len(h) < 2 {
			return nil // too common to skip ahead with
		}
	}
	rest := &syntax.Regexp{Op: syntax.OpConcat, Flags: t.Flags, Sub: append([]*syntax.Regexp{{Op: syntax.OpBeginText}}, t.Sub[1:]...)}
	anch, err := regexp.Compile(rest.String())
	if err != nil {
		return nil
	}
	idx := anch.SubexpIndex("secret")
	if idx <= 0 {
		return nil
	}
	f := &delimFast{anch: anch, idx: idx}
	if len(heads) == 1 {
		f.head = heads[0]
	} else {
		f.heads = heads
		for _, h := range heads {
			f.first[h[0]] = true
		}
	}
	return f
}

// maxOpenings bounds the openings a fast path tries at each byte.
const maxOpenings = 16

// openings returns strings one of which every match of r starts with:
// the case-sensitive literals, small byte classes and alternations of
// them that r opens with, joined while they stay few. Nil when r opens
// with nothing of the kind.
func openings(r *syntax.Regexp) []string {
	if r.Op == syntax.OpCapture {
		return openings(r.Sub[0])
	}
	subs := []*syntax.Regexp{r}
	if r.Op == syntax.OpConcat {
		subs = r.Sub
	}
	out := []string{""}
	for _, sub := range subs {
		set := exactSet(sub)
		if set == nil || len(out)*len(set) > maxOpenings {
			break
		}
		var next []string
		for _, a := range out {
			for _, b := range set {
				next = append(next, a+b)
			}
		}
		out = next
	}
	if len(out) == 1 && out[0] == "" {
		return nil
	}
	return out
}

// exactSet returns every string r can match, when r is a case-sensitive
// literal, a class of a few ASCII bytes, or an alternation or group of
// those; nil otherwise.
func exactSet(r *syntax.Regexp) []string {
	switch r.Op {
	case syntax.OpLiteral:
		if r.Flags&syntax.FoldCase != 0 {
			return nil
		}
		return []string{string(r.Rune)}
	case syntax.OpCharClass:
		var out []string
		for i := 0; i+1 < len(r.Rune); i += 2 {
			if r.Rune[i+1] >= 0x80 || r.Rune[i+1]-r.Rune[i] >= maxOpenings {
				return nil
			}
			for c := r.Rune[i]; c <= r.Rune[i+1]; c++ {
				out = append(out, string(rune(c)))
			}
		}
		if len(out) == 0 || len(out) > maxOpenings {
			return nil
		}
		return out
	case syntax.OpCapture:
		return exactSet(r.Sub[0])
	case syntax.OpConcat:
		out := []string{""}
		for _, sub := range r.Sub {
			set := exactSet(sub)
			if set == nil || len(out)*len(set) > maxOpenings {
				return nil
			}
			var next []string
			for _, a := range out {
				for _, b := range set {
					next = append(next, a+b)
				}
			}
			out = next
		}
		return out
	case syntax.OpAlternate:
		var out []string
		for _, sub := range r.Sub {
			set := exactSet(sub)
			if set == nil {
				return nil
			}
			out = append(out, set...)
		}
		if len(out) > maxOpenings {
			return nil
		}
		return out
	}
	return nil
}

func hasEmptyWidth(r *syntax.Regexp) bool {
	switch r.Op {
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	}
	for _, s := range r.Sub {
		if hasEmptyWidth(s) {
			return true
		}
	}
	return false
}

// delimitedSpans is spansOf for a pattern written
// (?:^|[^class])(?P<secret>...)(?:$|[^class]). Such a pattern consumes
// the character after the secret, so a match that starts right behind
// it - the second of "tokA,tokB", or of two tokens a space apart - finds
// its leading delimiter already used and was never reported. Searching
// again from the end of each secret gives that delimiter back. A match
// that then begins at the very start of the remaining text took "^" for
// its delimiter, and is kept only when the byte really in front of it
// is one the leading class accepts.
func delimitedSpans(re rx.Regexp, s string, lead func(byte) bool) []Span {
	idx := re.SubexpIndex("secret")
	if idx <= 0 {
		return spansOf(re, s)
	}
	var out []Span
	for pos := 0; pos < len(s); {
		ms := re.FindAllStringSubmatchIndex(s[pos:], 1)
		if len(ms) == 0 {
			break
		}
		m := ms[0]
		st, en := m[2*idx], m[2*idx+1]
		if st < 0 {
			break
		}
		st, en = st+pos, en+pos
		if m[0] == m[2*idx] && pos > 0 && !lead(s[pos-1]) {
			pos = st + 1 // "^" stood in for a byte that is not a delimiter
			continue
		}
		out = append(out, Span{Start: st, End: en, Secret: s[st:en]})
		if en <= pos {
			en = pos + 1
		}
		pos = en
	}
	return out
}

// leadingDelimiter returns the test for the byte in front of a secret
// when re opens with (?:^|[class]) or (?:^|[class]|literal) ahead of a
// group named "secret", and nil otherwise.
func leadingDelimiter(re *regexp.Regexp) func(byte) bool {
	t, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil || t.Op != syntax.OpConcat || len(t.Sub) < 2 {
		return nil
	}
	if c := t.Sub[1]; c.Op != syntax.OpCapture || c.Name != "secret" {
		return nil
	}
	a := t.Sub[0]
	if a.Op != syntax.OpAlternate {
		return nil
	}
	var class []rune
	begin := false
	for _, x := range a.Sub {
		switch x.Op {
		case syntax.OpBeginText, syntax.OpBeginLine:
			begin = true
		case syntax.OpCharClass:
			class = x.Rune
		}
	}
	if !begin || class == nil {
		return nil
	}
	var tab [256]bool
	for i := 0; i+1 < len(class); i += 2 {
		lo, hi := class[i], class[i+1]
		for c := lo; c <= hi && c < 256; c++ {
			tab[c] = true
		}
		if hi >= 0x80 {
			for c := 0x80; c < 256; c++ {
				tab[c] = true // a byte of a multi-byte rune the class holds
			}
		}
	}
	return func(b byte) bool { return tab[b] }
}

// spansOf turns one pattern's matches into spans: the group named "secret"
// when the pattern has one, the whole match otherwise.
func spansOf(re rx.Regexp, s string) []Span {
	idx := re.SubexpIndex("secret")
	var out []Span
	for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
		st, en := m[0], m[1]
		if idx > 0 && m[2*idx] >= 0 {
			st, en = m[2*idx], m[2*idx+1]
		}
		out = append(out, Span{Start: st, End: en, Secret: s[st:en]})
	}
	return out
}

var minLens sync.Map // *regexp.Regexp -> int

// MinMatchLen is a lower bound on the length in bytes of any match of re.
func MinMatchLen(re *regexp.Regexp) int {
	if v, ok := minLens.Load(re); ok {
		return v.(int)
	}
	n := 0
	if t, err := syntax.Parse(re.String(), syntax.Perl); err == nil {
		n = minLen(t.Simplify())
	}
	minLens.Store(re, n)
	return n
}

type reInfo struct {
	min  int
	req  runReq
	lead func(byte) bool // the leading delimiter, for a delimited pattern
	fast *delimFast      // the literal-led path for a delimited pattern
}

var reInfos sync.Map // *regexp.Regexp -> reInfo

func reInfoFor(re *regexp.Regexp) reInfo {
	if v, ok := reInfos.Load(re); ok {
		return v.(reInfo)
	}
	info := reInfo{min: MinMatchLen(re), req: requiredRun(re), lead: leadingDelimiter(re)}
	if info.lead != nil {
		info.fast = delimitedFast(re)
	}
	reInfos.Store(re, info)
	return info
}

func minLen(r *syntax.Regexp) int {
	switch r.Op {
	case syntax.OpLiteral:
		return len(r.Rune) // each rune is at least one byte
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return 1
	case syntax.OpCapture, syntax.OpPlus:
		return minLen(r.Sub[0])
	case syntax.OpRepeat:
		return r.Min * minLen(r.Sub[0])
	case syntax.OpConcat:
		n := 0
		for _, s := range r.Sub {
			n += minLen(s)
		}
		return n
	case syntax.OpAlternate:
		n := -1
		for _, s := range r.Sub {
			if m := minLen(s); n < 0 || m < n {
				n = m
			}
		}
		if n < 0 {
			return 0
		}
		return n
	}
	return 0 // empty, star, quest, anchors, boundaries
}

var registry []*Detector

// Register adds detectors to the built-in set.
// weakPrefix lists detectors whose prefix is short or common enough to
// appear inside unrelated base64/random text.
var weakPrefix = map[string]bool{
	"recaptcha-key": true, "facebook-access-token": true, "twitter-bearer-token": true, "datadog-client-token": true,
	"mailchimp-api-key": true, "hcaptcha-secret": true, "resend-api-key": true, "elevenlabs-api-key": true,
	"statsig-client-key": true, "statsig-secret-key": true, "airtable-pat": true, "dropbox-token": true,
	"infisical-token": true, "discord-bot-token": true, "mapbox-public-token": true,
	"mapbox-secret-token": true, "square-token": true, "twilio-api-key": true, "huggingface-token": true,
}

func Register(ds ...*Detector) {
	for _, d := range ds {
		d.Prepare()
		if d.CheckNote == "" {
			d.CheckNote = detectorNotes[d.ID]
		}
		if weakPrefix[d.ID] {
			d.Strict = true
		}
	}
	registry = append(registry, ds...)
	gateMu.Lock()
	registryVersion++
	registryGen.Store(int64(registryVersion))
	gateMu.Unlock()
}

// Prepare readies a detector for Run (lower-cased keywords). Register calls
// it; call it yourself to run a detector that is not registered.
func (d *Detector) Prepare() {
	d.lowerKW = nil
	for _, k := range d.Keywords {
		d.lowerKW = append(d.lowerKW, strings.ToLower(k))
	}
}

// All returns the registered detectors sorted by ID.
func All() []*Detector {
	// the near-miss net reads its keywords off the other detectors, so
	// they are filled in here: by the time anything asks for the set,
	// every detector has registered.
	nearMissReady()
	out := append([]*Detector(nil), registry...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Unregister removes a detector (used to reload user rules).
func Unregister(id string) {
	out := registry[:0]
	for _, d := range registry {
		if d.ID != id {
			out = append(out, d)
		}
	}
	registry = out
	gateMu.Lock()
	registryVersion++
	registryGen.Store(int64(registryVersion))
	gateMu.Unlock()
}

// ByID finds a detector.
func ByID(id string) *Detector {
	for _, d := range registry {
		if d.ID == id {
			return d
		}
	}
	return nil
}

// KeyHas reports whether the lower-cased key contains any of the words.
func KeyHas(key string, words ...string) bool {
	k := strings.ToLower(key)
	for _, w := range words {
		if strings.Contains(k, w) {
			return true
		}
	}
	return false
}

// boundary wraps a token regexp so it does not match inside a longer word.
func boundary(core string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^A-Za-z0-9_\-])(?P<secret>` + core + `)(?:$|[^A-Za-z0-9_\-])`)
}

// ObfuscatedName: identifiers generated by obfuscators: _0x3c8607 (hex)
// or the 5-letter mixed-case keys of obfuscator.io's control-flow objects.
func ObfuscatedName(k string) bool {
	if strings.HasPrefix(k, "_0x") {
		return true
	}
	if len(k) != 5 {
		return false
	}
	up, lo := 0, 0
	for i := 0; i < len(k); i++ {
		switch c := k[i]; {
		case c >= 'A' && c <= 'Z':
			up++
		case c >= 'a' && c <= 'z':
			lo++
		default:
			return false
		}
	}
	return up >= 1 && lo >= 1 && !(up == 1 && k[0] >= 'A' && k[0] <= 'Z') // not a Word
}
