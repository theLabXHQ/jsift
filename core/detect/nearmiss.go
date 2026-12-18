package detect

// A value that carries a provider's own literal prefix, and the length
// that provider's format has, but breaks the format's alphabet is still
// evidence that a credential was there. The AWS access key ID showed what
// happens without this: the pattern accepted only base32, so an
// anonymised AKIAPHPKIKII1FHANEDJ matched nothing and was reported
// nowhere - not even at info - while a valid one was reported in full.
//
// This detector is the net under all the others. Its table is derived
// from the rules themselves: every detector whose pattern must begin with
// a literal distinctive enough to name one provider contributes that
// literal and the length range its pattern accepts. A value that carries
// such a literal at a value boundary, has a length the format allows, and
// is not accepted by any detector that owns the literal, is reported with
// the reason. Nothing it reports is ever a secret: every span carries
// Dropped, so the finding is listed at info and counts nowhere.

import (
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"sync"
)

func init() {
	Register(&Detector{
		ID: "near-miss-provider-value", Name: "Value one character off a provider's format",
		Kind: Suspicious, Severity: Low,
		// Keywords are the derived literals; All fills them in before a
		// scan builds its gate, because they can only be read off the
		// other detectors once every one of them has registered.
		Match:     nearMiss,
		Redact:    [2]int{8, 4},
		CheckNote: "The value is not a usable credential as it stands - it breaks the format's own alphabet. It is reported because the prefix is a provider's, so a real key was likely here and was anonymised, truncated or retyped.",
		Examples: []Example{
			// shpat_ with an O in a body Shopify writes in hex only
			{`var t="shpat_6b18ae00b739f2ca1617dd7c5b99e1cO"`, "shpat_6b18ae00b739f2ca1617dd7c5b99e1cO"},
		},
	})
}

// nearMissPrefix is one literal and what the detectors owning it accept.
type nearMissPrefix struct {
	lit    string
	lo, hi int
	owners []*Re
	names  []string
	ids    []string
}

var (
	nearMissMu   sync.Mutex
	nearMissVer  = -1
	nearMissTab  map[string]*nearMissPrefix
	nearMissFind *regexp.Regexp
)

// nearMissReady derives the table from the registry, once per change to
// it. It must not ask for gateMu: DefaultGate holds that lock while it
// calls All, and All calls this.
func nearMissReady() (map[string]*nearMissPrefix, *regexp.Regexp) {
	ver := int(registryGen.Load())
	nearMissMu.Lock()
	defer nearMissMu.Unlock()
	if nearMissVer == ver {
		return nearMissTab, nearMissFind
	}
	tab := map[string]*nearMissPrefix{}
	for _, d := range registry {
		if d.Pattern == nil || d.ID == "near-miss-provider-value" {
			continue
		}
		for _, l := range patternLeads(d.Pattern.String()) {
			if !nearMissLiteral(l.lit) || l.hi < 0 || l.hi > 256 || l.lo < len(l.lit)+4 {
				continue
			}
			p := tab[l.lit]
			if p == nil {
				p = &nearMissPrefix{lit: l.lit, lo: l.lo, hi: l.hi}
				tab[l.lit] = p
			}
			if l.lo < p.lo {
				p.lo = l.lo
			}
			if l.hi > p.hi {
				p.hi = l.hi
			}
			p.owners = append(p.owners, d.Pattern)
			p.names = append(p.names, d.Name)
			p.ids = append(p.ids, d.ID)
		}
	}
	lits := make([]string, 0, len(tab))
	for l := range tab {
		lits = append(lits, l)
	}
	// longest first, so a value starting with amzn1.application-oa2-client.
	// is read as that and not as the shorter literal inside it
	sort.Slice(lits, func(i, j int) bool {
		if len(lits[i]) != len(lits[j]) {
			return len(lits[i]) > len(lits[j])
		}
		return lits[i] < lits[j]
	})
	var find *regexp.Regexp
	if len(lits) > 0 {
		quoted := make([]string, len(lits))
		for i, l := range lits {
			quoted[i] = regexp.QuoteMeta(l)
		}
		find = regexp.MustCompile(`(?:^|[^A-Za-z0-9_\-.])(` + strings.Join(quoted, "|") + `)`)
	}
	nearMissTab, nearMissFind, nearMissVer = tab, find, ver
	// give the net its literals as keywords, so a scan's gate reaches it
	// only for a string that holds one. They can be read off the other
	// detectors only once every one of them has registered, which is why
	// this is here and not in init.
	for _, d := range registry {
		if d.ID == "near-miss-provider-value" {
			d.Keywords = lits
			d.Prepare()
			break
		}
	}
	return tab, find
}

// genericWord lists the words a prefix can be built from that name no
// provider at all. Without this gate a literal made only of these
// floods the report with info findings: secret_ read
// secret_value.encode as a near miss, and test_ read
// test_pythonpackage_basic.
var genericWord = map[string]bool{
	"secret": true, "secrets": true, "test": true, "tests": true, "testing": true, "live": true,
	"prod": true, "production": true, "stage": true, "staging": true, "sandbox": true, "sdbx": true,
	"dev": true, "development": true, "preview": true, "demo": true, "local": true, "default": true,
	"key": true, "keys": true, "token": true, "tokens": true, "api": true, "apikey": true,
	"access": true, "auth": true, "client": true, "server": true, "console": true, "app": true,
	"user": true, "users": true, "admin": true, "root": true, "org": true, "project": true,
	"policy": true, "pool": true, "events": true, "integrity": true, "value": true, "data": true,
	"config": true, "password": true, "pass": true, "session": true, "public": true, "private": true,
	"prv": true, "pub": true, "sec": true, "name": true, "type": true, "code": true, "hash": true,
	"id": true, "ids": true, "main": true, "file": true, "temp": true, "sample": true, "example": true,
	"goog": true, "amzn": true, "appl": true, "stake": true, "seti": true, "jina": true, "skey": true,
	"spat": true, "dryrunsec": true,
}

// nearMissLiteral: a literal that names one provider on its own. A
// separator after a name of three or more characters is the strongest
// sign (shpat_, amzn.mws., PMAK-); without one the literal has to be
// longer and carry a case pattern a word does not. Either way a literal
// built only of generic words is refused: it would read ordinary code.
func nearMissLiteral(lit string) bool {
	if len(lit) < 5 || len(lit) > 64 {
		return false
	}
	if strings.ContainsAny(lit, " =:/") {
		return false // a URL or a connection string, not a value's prefix
	}
	if allGeneric(lit) {
		return false
	}
	if i := strings.IndexAny(lit, "_-.$+"); i >= 3 {
		return true
	}
	return strings.ToUpper(lit) == lit || strings.ToLower(lit) != lit
}

// allGeneric reports whether every word of the literal names nothing.
func allGeneric(lit string) bool {
	seg := strings.FieldsFunc(strings.ToLower(lit), func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == '$' || r == '+'
	})
	if len(seg) == 0 {
		return false
	}
	for _, w := range seg {
		if !genericWord[w] {
			return false
		}
	}
	return true
}

// nearMissBody: what a value may hold past its prefix. Wider than any
// one format's alphabet on purpose - the point is to read the value a
// stricter pattern refused.
var nearMissBody = regexp.MustCompile(`^[A-Za-z0-9_\-.$]+`)

func nearMiss(in Input) []Span {
	tab, find := nearMissReady()
	if find == nil || in.Value == "" {
		return nil
	}
	var out []Span
	for _, m := range find.FindAllStringSubmatchIndex(in.Value, -1) {
		at, lit := m[2], in.Value[m[2]:m[3]]
		p := tab[lit]
		if p == nil {
			continue
		}
		val := lit + nearMissBody.FindString(in.Value[at+len(lit):])
		if len(val) < p.lo || len(val) > p.hi {
			continue
		}
		owned := false
		for _, op := range p.owners {
			// the same boundaries boundary() gives the owner's pattern
			if op.Get().MatchString(" " + val + " ") {
				owned = true
				break
			}
		}
		if owned {
			continue // the format accepts it: its own detector decides
		}
		out = append(out, Span{
			Start: at, End: at + len(val), Secret: val,
			Dropped: "carries the " + lit + " prefix of " + p.names[0] +
				" and that format's length, but breaks its alphabet: not a usable key, so a real one was likely anonymised or retyped here",
			Extra: map[string]string{"near": p.ids[0]},
		})
	}
	return out
}

// ---- reading a pattern's leading literal ----

// nmLead is one literal a pattern can begin with, and the smallest and
// largest length the branch carrying it accepts.
type nmLead struct {
	lit    string
	lo, hi int
}

// patternLeads returns one lead per alternative the pattern offers, so
// shpat_|shpca_|shppa_ gives three usable prefixes rather than the "shp"
// they happen to share. A pattern built by boundary() keeps the format
// itself in the "secret" group, so that group is what is read when there
// is one. A length of -1 means the branch accepts any length.
func patternLeads(src string) []nmLead {
	p, err := syntax.Parse(src, syntax.Perl)
	if err != nil {
		return nil
	}
	p = p.Simplify()
	if sub := namedGroup(p, "secret"); sub != nil {
		p = sub
	}
	var out []nmLead
	for _, b := range branches(p, 0) {
		lit, lo, hi := syntaxLead(b)
		out = append(out, nmLead{lit, lo, hi})
	}
	return out
}

// branches expands the alternations at the head of a pattern, so each
// prefix a match may start with is read on its own. The count is capped:
// a pattern with many alternatives says nothing distinctive anyway.
func branches(re *syntax.Regexp, depth int) []*syntax.Regexp {
	if depth > 3 {
		return []*syntax.Regexp{re}
	}
	switch re.Op {
	case syntax.OpCapture:
		if len(re.Sub) == 1 {
			return branches(re.Sub[0], depth+1)
		}
	case syntax.OpAlternate:
		if len(re.Sub) > 16 {
			return []*syntax.Regexp{re}
		}
		var out []*syntax.Regexp
		for _, s := range re.Sub {
			out = append(out, branches(s, depth+1)...)
		}
		return out
	case syntax.OpConcat:
		// distribute the first alternation that still sits inside the
		// leading literal, so shp(?:at|ca|pa)_ gives shpat_, shpca_ and
		// shppa_ rather than the shp they share
		k := -1
		for i, s := range re.Sub {
			if s.Op == syntax.OpLiteral {
				continue
			}
			if altOf(s) != nil {
				k = i
			}
			break
		}
		if k < 0 {
			break
		}
		heads := branches(re.Sub[k], depth+1)
		if len(heads) > 16 || len(heads) == 0 {
			break
		}
		var out []*syntax.Regexp
		for _, h := range heads {
			sub := append([]*syntax.Regexp{}, re.Sub[:k]...)
			sub = append(sub, h)
			sub = append(sub, re.Sub[k+1:]...)
			out = append(out, &syntax.Regexp{Op: syntax.OpConcat, Sub: sub, Flags: re.Flags})
		}
		return out
	}
	return []*syntax.Regexp{re}
}

func syntaxLead(re *syntax.Regexp) (lit string, lo, hi int) {
	switch re.Op {
	case syntax.OpLiteral:
		s := string(re.Rune)
		return s, len(s), len(s)
	case syntax.OpConcat:
		var b strings.Builder
		done := false
		for _, s := range re.Sub {
			l, slo, shi := syntaxLead(s)
			lo += slo
			if hi >= 0 && shi >= 0 {
				hi += shi
			} else {
				hi = -1
			}
			if !done {
				b.WriteString(l)
				if l == "" || slo != shi || s.Op != syntax.OpLiteral {
					done = true
				}
			}
		}
		return b.String(), lo, hi
	case syntax.OpCapture:
		if len(re.Sub) == 1 {
			return syntaxLead(re.Sub[0])
		}
	case syntax.OpRepeat:
		if len(re.Sub) == 1 {
			_, slo, shi := syntaxLead(re.Sub[0])
			h := -1
			if re.Max >= 0 && shi >= 0 {
				h = shi * re.Max
			}
			return "", slo * re.Min, h
		}
		return "", 0, -1
	case syntax.OpQuest:
		_, _, shi := syntaxLead(re.Sub[0])
		return "", 0, shi
	case syntax.OpStar:
		return "", 0, -1
	case syntax.OpPlus:
		_, slo, _ := syntaxLead(re.Sub[0])
		return "", slo, -1
	case syntax.OpAlternate:
		// the literal counts only as far as every branch shares it
		first, flo, fhi := syntaxLead(re.Sub[0])
		for _, s := range re.Sub[1:] {
			l, slo, shi := syntaxLead(s)
			first = commonPrefix(first, l)
			if slo < flo {
				flo = slo
			}
			if shi < 0 || fhi < 0 {
				fhi = -1
			} else if shi > fhi {
				fhi = shi
			}
		}
		return first, flo, fhi
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return "", 1, 1
	}
	return "", 0, 0
}

// altOf returns the alternation this node is, or that a capture wraps.
func altOf(re *syntax.Regexp) *syntax.Regexp {
	if re.Op == syntax.OpAlternate {
		return re
	}
	if re.Op == syntax.OpCapture && len(re.Sub) == 1 {
		return altOf(re.Sub[0])
	}
	return nil
}

// namedGroup finds the subtree of the capture group with this name.
func namedGroup(re *syntax.Regexp, want string) *syntax.Regexp {
	if re.Op == syntax.OpCapture && re.Name == want && len(re.Sub) == 1 {
		return re.Sub[0]
	}
	for _, s := range re.Sub {
		if g := namedGroup(s, want); g != nil {
			return g
		}
	}
	return nil
}

func commonPrefix(a, b string) string {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	i := 0
	for i < n && a[i] == b[i] {
		i++
	}
	return a[:i]
}
