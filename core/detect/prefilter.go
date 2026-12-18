package detect

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"
)

// A pre-filter for regexps without a literal to search for: most token
// patterns require a run of characters of one class ("[a-f0-9]{56,64}",
// "[A-Za-z0-9]{32}"). A string without such a run cannot match, and one
// pass over its bytes is far cheaper than the regexp engine. The table is
// a superset of the class (every byte >= 0x80 counts when the class has
// non-ASCII runes), so the filter never rejects a possible match.

type runReq struct {
	class *[256]bool
	n     int
	lit   string // a literal every match contains (case-sensitive)
}

var runReqs sync.Map // *regexp.Regexp -> runReq

// minUsefulRun: shorter runs reject too little to pay for the pass.
const minUsefulRun = 8

func requiredRun(re *regexp.Regexp) runReq {
	if v, ok := runReqs.Load(re); ok {
		return v.(runReq)
	}
	var best runReq
	if t, err := syntax.Parse(re.String(), syntax.Perl); err == nil {
		collectRuns(t, &best)
	}
	if best.n < minUsefulRun {
		best.class, best.n = nil, 0
	}
	runReqs.Store(re, best)
	return best
}

// collectRuns walks the parts every match must contain (concatenations,
// groups, repeats with a minimum) and keeps the longest class run.
func collectRuns(r *syntax.Regexp, best *runReq) {
	switch r.Op {
	case syntax.OpConcat:
		for _, s := range r.Sub {
			collectRuns(s, best)
		}
	case syntax.OpLiteral:
		if r.Flags&syntax.FoldCase == 0 && len(r.Rune) > len([]rune(best.lit)) {
			best.lit = string(r.Rune)
		}
	case syntax.OpCapture:
		collectRuns(r.Sub[0], best)
	case syntax.OpRepeat:
		if r.Min < 1 {
			return
		}
		if s := r.Sub[0]; s.Op == syntax.OpCharClass {
			if r.Min > best.n {
				best.class, best.n = classTable(s.Rune), r.Min
			}
			return
		}
		collectRuns(r.Sub[0], best)
	}
}

func classTable(ranges []rune) *[256]bool {
	var t [256]bool
	for i := 0; i+1 < len(ranges); i += 2 {
		lo, hi := ranges[i], ranges[i+1]
		if hi >= 0x80 {
			for b := 0x80; b < 256; b++ {
				t[b] = true
			}
		}
		for c := lo; c <= hi && c < 0x80; c++ {
			t[c] = true
		}
	}
	return &t
}

// mayMatch reports whether s can hold a match of re as far as its
// required run tells.
func mayMatch(re *regexp.Regexp, s string) bool {
	return requiredRun(re).allows(s)
}

// allows reports whether s can hold a match, given the required literal
// and class run.
func (req runReq) allows(s string) bool {
	if req.lit != "" && !strings.Contains(s, req.lit) {
		return false
	}
	if req.class == nil {
		return true
	}
	run := 0
	for i := 0; i < len(s); i++ {
		if req.class[s[i]] {
			run++
			if run >= req.n {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}
