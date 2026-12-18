package textscan

import (
	"encoding/hex"
	"html"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/theLabXHQ/jsift/core/jsstr"
)

// Decoded finds encoded runs in text — percent-encoding, %uXXXX, \uXXXX
// written with one or more backslashes, \xXX, long hex dumps, HTML
// entities, and zero-width characters inserted into a token — decodes
// them, and returns the decoded runs plus the pairs and query parameters
// found inside them. Offsets point at the encoded run.
func Decoded(text string) []jsstr.Str {
	if len(text) > 8<<20 {
		return nil
	}
	var out []jsstr.Str
	emit := func(dec string, st, end int, step string) {
		if len(dec) < 8 {
			return
		}
		out = append(out, jsstr.Str{Value: dec, Start: st - 1, End: end + 1, Chain: []string{step}})
		for _, p := range inlinePairs([]byte(dec)) {
			p.Start, p.End, p.Chain = st-1, end+1, append([]string{step}, p.Chain...)
			out = append(out, p)
		}
		for _, p := range QueryPairs(dec) {
			p.Start, p.End, p.Chain = st-1, end+1, append([]string{step}, p.Chain...)
			out = append(out, p)
		}
	}
	if strings.Contains(text, "%") {
		for _, m := range pctURun.FindAllStringIndex(text, -1) {
			emit(decodePctU(text[m[0]:m[1]]), m[0], m[1], "percent-u")
		}
		for _, m := range pctRun.FindAllStringIndex(text, -1) {
			run := text[m[0]:m[1]]
			if dec, err := url.QueryUnescape(run); err == nil && dec != run {
				emit(dec, m[0], m[1], "urldecode")
			} else if dec, err := url.PathUnescape(run); err == nil && dec != run {
				emit(dec, m[0], m[1], "urldecode")
			}
		}
	}
	if strings.Contains(text, `\`) {
		for _, m := range escRun.FindAllStringIndex(text, -1) {
			if dec, ok := decodeEscRun(text[m[0]:m[1]]); ok {
				emit(dec, m[0], m[1], "unescape")
			}
		}
	}
	for _, m := range HexRuns(text, 32, 1000, false, -1) {
		run := text[m[0]:m[1]]
		if len(run)%2 != 0 {
			continue
		}
		b, err := hex.DecodeString(run)
		if err != nil || !printableText(b) {
			continue
		}
		emit(string(b), m[0], m[1], "hex")
	}
	if strings.Contains(text, "&") && entityRe.MatchString(text) {
		for _, m := range entityLine.FindAllStringIndex(text, -1) {
			line := text[m[0]:m[1]]
			if dec := html.UnescapeString(line); dec != line {
				for _, p := range inlinePairs([]byte(dec)) {
					p.Start, p.End, p.Chain = m[0]-1, m[1]+1, append([]string{"html-entity"}, p.Chain...)
					out = append(out, p)
				}
			}
		}
	}
	if strings.ContainsAny(text, zeroWidth) {
		for _, m := range zwRun.FindAllStringIndex(text, -1) {
			run := text[m[0]:m[1]]
			dec := strings.Map(func(r rune) rune {
				if strings.ContainsRune(zeroWidth, r) {
					return -1
				}
				return r
			}, run)
			emit(dec, m[0], m[1], "zero-width")
		}
	}
	return out
}

const zeroWidth = "\u200b\u200c\u200d\u2060\ufeff\u00ad"

var (
	pctRun     = regexp.MustCompile(`[^\s"'<>` + "`" + `]*%[0-9A-Fa-f]{2}[^\s"'<>` + "`" + `]*`)
	pctURun    = regexp.MustCompile(`(?:%u[0-9A-Fa-f]{4}){6,}`)
	escRun     = regexp.MustCompile(`(?:\\+(?:u[0-9A-Fa-f]{4}|u\{[0-9A-Fa-f]{1,6}\}|x[0-9A-Fa-f]{2})){6,}`)
	entityRe   = regexp.MustCompile(`&(?:quot|apos|amp|lt|gt|#\d{2,5}|#x[0-9A-Fa-f]{2,4});`)
	entityLine = regexp.MustCompile(`[^\n]*&(?:quot|apos|amp|lt|gt|#\d{2,5}|#x[0-9A-Fa-f]{2,4});[^\n]*`)
	zwRun      = regexp.MustCompile(`[A-Za-z0-9_\-+/=.\x{200b}\x{200c}\x{200d}\x{2060}\x{feff}\x{ad}]*[\x{200b}\x{200c}\x{200d}\x{2060}\x{feff}\x{ad}][A-Za-z0-9_\-+/=.\x{200b}\x{200c}\x{200d}\x{2060}\x{feff}\x{ad}]*`)
	escUnit    = regexp.MustCompile(`\\+(?:u([0-9A-Fa-f]{4})|u\{([0-9A-Fa-f]{1,6})\}|x([0-9A-Fa-f]{2}))`)
)

func decodePctU(run string) string {
	var b strings.Builder
	for i := 0; i+6 <= len(run); i += 6 {
		n, err := strconv.ParseUint(run[i+2:i+6], 16, 32)
		if err != nil {
			return ""
		}
		b.WriteRune(rune(n))
	}
	return b.String()
}

func decodeEscRun(run string) (string, bool) {
	var b strings.Builder
	for _, m := range escUnit.FindAllStringSubmatch(run, -1) {
		h := m[1] + m[2] + m[3]
		n, err := strconv.ParseUint(h, 16, 32)
		if err != nil || !utf8.ValidRune(rune(n)) {
			return "", false
		}
		b.WriteRune(rune(n))
	}
	s := b.String()
	return s, s != "" && isPrintableASCII(s)
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// printableText: decoded bytes that read as ASCII text with an assignment
// or separator in them, not random binary.
func printableText(b []byte) bool {
	if len(b) < 12 {
		return false
	}
	letters := 0
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			if c != '\n' && c != '\r' && c != '\t' {
				return false
			}
		}
		if (c|0x20) >= 'a' && (c|0x20) <= 'z' {
			letters++
		}
	}
	s := string(b)
	return letters*2 >= len(b) && strings.ContainsAny(s, "=:")
}

// QueryPairs splits URL query strings and form bodies (a=1&b=2) into
// key/value candidates. Nested assignments keep the innermost key:
// body=client_secret=X gives client_secret: X.
func QueryPairs(text string) []jsstr.Str {
	if !strings.Contains(text, "=") || len(text) > 1<<20 {
		return nil
	}
	var out []jsstr.Str
	for _, m := range queryRun.FindAllStringIndex(text, -1) {
		run := text[m[0]:m[1]]
		if i := strings.IndexByte(run, '?'); i >= 0 {
			run = run[i+1:]
		}
		for _, seg := range strings.FieldsFunc(run, func(r rune) bool { return r == '&' || r == '?' || r == ';' }) {
			pad := len(seg) - len(strings.TrimRight(seg, "="))
			parts := strings.Split(seg[:len(seg)-pad], "=")
			if len(parts) < 2 {
				continue
			}
			k, v := parts[len(parts)-2], parts[len(parts)-1]+strings.Repeat("=", pad)
			if i := strings.LastIndexAny(k, ":/ "); i >= 0 {
				k = k[i+1:]
			}
			if !queryKey.MatchString(k) || len(v) < 3 {
				continue
			}
			out = append(out, jsstr.Str{Value: v, Key: k, Path: k, Start: -1, End: -1, Chain: []string{"query"}})
		}
	}
	return out
}

var (
	queryRun = regexp.MustCompile(`[^\s"'<>` + "`" + `]*[A-Za-z_][\w.\-\[\]]*=[^\s"'<>` + "`" + `]+`)
	queryKey = regexp.MustCompile(`^[A-Za-z_][\w.\-\[\]]{0,64}$`)
)

// Light extracts pairs from a decoded payload (base64, hex): inline
// key=value pairs, config lines and query strings. Offsets are left to the
// caller.
func Light(text string) []jsstr.Str {
	if len(text) > 1<<20 || !strings.ContainsAny(text, "=:") {
		return nil
	}
	out := inlinePairs([]byte(text))
	if strings.Contains(text, "\n") || strings.Count(text, "=") == 1 {
		out = append(out, fromKeyValue([]byte(text))...)
	}
	out = append(out, QueryPairs(text)...)
	return expand(out)
}

// FromJSON walks a JSON document and returns its string values with their
// keys and dotted paths. Offsets are into text. Nil when text is not JSON.
func FromJSON(text string) []jsstr.Str {
	return expand(append(fromJSON([]byte(text)), dereferenced(text)...))
}

// dereferenced walks a devalue or turbo-stream payload rebuilt as objects.
// Offsets are unknown (the rebuilt text is not in the file).
func dereferenced(text string) []jsstr.Str {
	d, ok := Dereference(text)
	if !ok {
		return nil
	}
	out := fromJSON([]byte(d))
	for i := range out {
		out[i].Start, out[i].End = -1, -1
		out[i].Chain = append(out[i].Chain, "deref")
	}
	return out
}

// HexRuns returns the start and end of each run of hex digits that is a
// whole word (no letter, digit or _ on either side) and min to max long,
// of even length when even is set; at most n runs, all when n < 0. It is
// what \b[0-9A-Fa-f]{min,max}\b, and with even \b(?:[0-9A-Fa-f]{2}){min/2,}\b,
// find, read in one pass: a match can only start where a run does, and
// only end where it does, since a hex digit next to the cut is a word
// byte and leaves no boundary.
func HexRuns(s string, min, max int, even bool, n int) [][2]int {
	var out [][2]int
	for i := 0; i < len(s) && (n < 0 || len(out) < n); {
		if !isHexByte(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isHexByte(s[j]) {
			j++
		}
		l := j - i
		if l >= min && l <= max && (!even || l%2 == 0) && !isWordByte(s, i-1) && !isWordByte(s, j) {
			out = append(out, [2]int{i, j})
		}
		i = j
	}
	return out
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// isWordByte: s[i] is a \w byte (ASCII letter, digit or _); outside s, no.
func isWordByte(s string, i int) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	c := s[i]
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
