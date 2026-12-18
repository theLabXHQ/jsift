package scan

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/theLabXHQ/jsift/core/jsstr"
)

// Dean Edwards' packer: eval(function(p,a,c,k,e,d){...}('payload',a,c,
// 'w0|w1|...'.split('|'),0,{})). Unpacking is a deterministic token
// substitution (no eval): every word in the payload is a base-a number
// indexing the word list.

var packerRe = regexp.MustCompile(`\}\s*\(\s*'((?:\\.|[^'\\])*)'\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*'((?:\\.|[^'\\])*)'\.split\(\s*'\|'\s*\)`)

var packerWord = regexp.MustCompile(`\b\w+\b`)

// unpackPacker returns the unpacked sources of packer calls in src.
func unpackPacker(src string) []string {
	if !strings.Contains(src, "function(p,a,c,k,e,") || len(src) > 8<<20 {
		return nil
	}
	var out []string
	for _, m := range packerRe.FindAllStringSubmatch(src, 8) {
		p, ok1 := jsstr.Unquote([]byte("'" + m[1] + "'"))
		words, ok2 := jsstr.Unquote([]byte("'" + m[4] + "'"))
		a, err := strconv.Atoi(m[2])
		if !ok1 || !ok2 || err != nil || a < 2 || a > 95 {
			continue
		}
		k := strings.Split(words, "|")
		out = append(out, packerWord.ReplaceAllStringFunc(p, func(w string) string {
			n, ok := packerNumber(w, a)
			if !ok || n >= len(k) || k[n] == "" {
				return w
			}
			return k[n]
		}))
	}
	return out
}

// packerNumber decodes the packer's base-a digits: 0-9, a-z, then A-Z
// (String.fromCharCode(c+29) for digits above 35).
func packerNumber(w string, a int) (int, bool) {
	n := 0
	for i := 0; i < len(w); i++ {
		c := w[i]
		var d int
		switch {
		case c >= '0' && c <= '9':
			d = int(c - '0')
		case c >= 'a' && c <= 'z':
			d = int(c-'a') + 10
		case c >= 'A' && c <= 'Z':
			d = int(c-'A') + 36
		default:
			return 0, false
		}
		if d >= a {
			return 0, false
		}
		n = n*a + d
		if n > 1<<24 {
			return 0, false
		}
	}
	return n, true
}
