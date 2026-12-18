package textscan

import (
	"regexp"
	"strings"
)

// pairRe opens with (?:^|[delimiter]) and holds no literal the engine can
// skip ahead with, so FindAll tried it at every byte of every file that
// names a key word. Every match holds one of pairOpeners where its key
// word starts, at most pairKeyReach bytes after the match starts, with
// only name bytes between: the places a match can start are the
// delimiters just in front of those words. pairMatches tries pairRe,
// anchored, at those places only, in order, and returns what FindAll
// returns.
const pairLead = `(?:^|[\s,;/{(\[|&?=-])`

// pairKeyReach: the longest name before the key word
// ([a-z0-9]{1,12}_[a-z0-9]{1,12}_), plus the delimiter.
const pairKeyReach = 27

var (
	pairOpeners = []string{"pw", "ps", "pa", "secret", "token", "api", "access", "auth"}
	pairAt0     = anchoredPair(`^(?:|[\s,;/{(\[|&?=-])`) // at the start of the text: "^" first, as in pairRe
	pairAtP     = anchoredPair(`^[\s,;/{(\[|&?=-]`)
)

func anchoredPair(lead string) *regexp.Regexp {
	src := pairRe.String()
	if !strings.Contains(src, pairLead) {
		panic("textscan: pairRe no longer opens with " + pairLead)
	}
	return regexp.MustCompile(strings.Replace(src, pairLead, lead, 1))
}

// pairMatches is pairRe.FindAllStringSubmatchIndex(text, -1).
func pairMatches(text string) [][]int {
	// (?i) matches k as the Kelvin sign and s as the long s, which are
	// not one byte: leave such text to the engine
	if strings.Contains(text, "K") || strings.Contains(text, "ſ") {
		return pairRe.FindAllStringSubmatchIndex(text, -1)
	}
	var out [][]int
	pos, tried := 0, -1 // next match starts at pos or later; starts up to tried are done
	for q := nextPairWord(text, 0); q >= 0; q = nextPairWord(text, q+1) {
		// the name before the word: name bytes back from q
		r := q
		for r > 0 && r > q-pairKeyReach && nameByte(text[r-1]) {
			r--
		}
		from := max(r-1, q-pairKeyReach, pos, tried+1, 0)
		end := q // a delimiter stands before the name
		if q == 0 {
			end = 1 // or "^" at the text's start, with the name at 0
		}
		for p := from; p < end; p++ {
			re := pairAtP
			if p == 0 {
				re = pairAt0
			} else if !pairDelim(text[p]) {
				continue
			}
			m := re.FindStringSubmatchIndex(text[p:])
			if m == nil {
				continue
			}
			for i := range m {
				if m[i] >= 0 {
					m[i] += p
				}
			}
			out = append(out, m)
			pos = m[1]
			break
		}
		tried = max(tried, q-1, pos-1)
		if pos > q+1 {
			q = pos - 1 // the next key word starts after this match's start
		}
	}
	return out
}

// nextPairWord returns the first place at or after from where one of
// pairOpeners starts, in any ASCII case, or -1.
func nextPairWord(s string, from int) int {
	for i := from; i < len(s); i++ {
		switch s[i] | 0x20 {
		case 'p', 's', 't', 'a':
			for _, w := range pairOpeners {
				if len(s)-i >= len(w) && strings.EqualFold(s[i:i+len(w)], w) {
					return i
				}
			}
		}
	}
	return -1
}

func nameByte(c byte) bool {
	return c == '_' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// pairDelim: the bytes of pairRe's leading class.
func pairDelim(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\f', '\r', ',', ';', '/', '{', '(', '[', '|', '&', '?', '=', '-':
		return true
	}
	return false
}
