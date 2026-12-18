package textscan

import (
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"

	"github.com/theLabXHQ/jsift/core/jsstr"
)

// Keys written as byte arrays: Go []byte{207, 13, ...}, Java/C# new
// byte[]{(byte)0x9c, -12, ...}, C unsigned char key[] = {0x..}, Python
// bytes([..]), JS new Uint8Array([..]). Each array of 16 to 512 bytes
// becomes a hex string under the name it is assigned to, so the generic
// detectors judge it like a hex literal with that name.

var (
	byteArray   = regexp.MustCompile(`[\[{]\s*(?:\(\s*(?:byte|char|uint8_t)\s*\)\s*)?-?(?:0[xX][0-9a-fA-F]{1,2}|\d{1,3})(?:\s*,\s*(?:\(\s*(?:byte|char|uint8_t)\s*\)\s*)?-?(?:0[xX][0-9a-fA-F]{1,2}|\d{1,3})){15,}\s*,?\s*[\]}]`)
	byteElem    = regexp.MustCompile(`-?(?:0[xX][0-9a-fA-F]{1,2}|\d{1,3})`)
	castRe      = regexp.MustCompile(`\(\s*(?:byte|char|uint8_t)\s*\)`)
	arrayAssign = regexp.MustCompile(`([A-Za-z_][\w]*)\s*(?:\[[^\]]*\])?\s*(?::=|=>|=|:)`)
	typeTail    = regexp.MustCompile(`^[\s\w\[\]().<>*&]*$`)
)

// ByteArrays returns the byte-array literals of a source as hex strings.
func ByteArrays(text string) []jsstr.Str {
	if len(text) > 8<<20 || strings.Count(text, ",") < 15 || !byteArrayHint(text) {
		return nil
	}
	var out []jsstr.Str
	for _, m := range byteArrayAt(text) {
		body := castRe.ReplaceAllString(text[m[0]+1:m[1]-1], "")
		var b []byte
		ok := true
		for _, e := range byteElem.FindAllString(body, -1) {
			n, err := strconv.ParseInt(e, 0, 32)
			if err != nil || n < -128 || n > 255 {
				ok = false
				break
			}
			b = append(b, byte(n))
		}
		if !ok || len(b) < 16 || len(b) > 512 {
			continue
		}
		key := arrayName(text, m[0])
		if key == "" || notKeyArray.MatchString(key) {
			continue
		}
		v := hex.EncodeToString(b)
		if printable(b) {
			v = string(b) // a string written as bytes ("--- TRUNCATED ---", a password)
		} else if !randomBytes(b) {
			continue // 1, 2, …, 16 or a table
		}
		out = append(out, jsstr.Str{Value: v, Start: m[0], End: m[1], Key: key, Path: key, Chain: []string{"bytes"}})
	}
	return out
}

// byteArrayFull is byteArray anchored at both ends.
var byteArrayFull = regexp.MustCompile(`^(?:` + byteArray.String() + `)$`)

// byteArrayAt is byteArray.FindAllStringIndex(text, -1), found from the
// brackets instead of from every position. A match opens with "[" or "{"
// and its body holds no bracket, so a match that starts at a bracket ends
// at the first "]" or "}" after it: only that span needs the regexp, and
// only when it holds the 15 commas the pattern requires.
func byteArrayAt(text string) [][]int {
	var out [][]int
	for i := 0; i < len(text); i++ {
		if c := text[i]; c != '[' && c != '{' {
			continue
		}
		k := i + 1
		for k < len(text) && (text[k] == ' ' || text[k] == '\t' || text[k] == '\n' || text[k] == '\r' || text[k] == '\f' || text[k] == '\v') {
			k++
		}
		if k >= len(text) || !(text[k] == '-' || text[k] == '(' || text[k] >= '0' && text[k] <= '9') {
			continue
		}
		j := strings.IndexAny(text[k:], "]}")
		if j < 0 {
			break
		}
		end := k + j + 1
		if strings.Count(text[i:end], ",") >= 15 && byteArrayFull.MatchString(text[i:end]) {
			out = append(out, []int{i, end})
			i = end - 1
		}
	}
	return out
}

// notKeyArray: names of arrays that hold results or public inputs.
var notKeyArray = regexp.MustCompile(`(?i)expect|want|got|resp|result|output|digest|hash|sum|nonce|iv$|salt|challenge|plain|cipher_?text|encrypted|signature|sig$|mac$|tag$|public|pub_?key|cert`)

func printable(b []byte) bool {
	for _, c := range b {
		if (c < 0x20 || c > 0x7e) && c != '\t' && c != '\n' && c != '\r' {
			return false
		}
	}
	return true
}

// randomBytes: generated key material: mostly distinct values spread over
// the byte range, not an arithmetic run (1, 2, 3 …) or a small table.
func randomBytes(b []byte) bool {
	seen := map[byte]bool{}
	high, steps := 0, 0
	for i, c := range b {
		seen[c] = true
		if c >= 0x80 {
			high++
		}
		if i >= 2 && int(c)-int(b[i-1]) == int(b[i-1])-int(b[i-2]) {
			steps++
		}
	}
	n := len(b)
	return len(seen)*10 >= n*7 && high*100 >= n*15 && high*100 <= n*85 && steps*4 < n
}

// byteArrayHint: the source names a byte type somewhere; arrays of numbers
// elsewhere are data tables, not keys.
func byteArrayHint(text string) bool {
	for _, w := range []string{"byte", "Byte", "uint8", "Uint8Array", "char ", "char[", "bytes(", "bytearray(", "u8"} {
		if strings.Contains(text, w) {
			return true
		}
	}
	return false
}

// arrayName: the variable or field an array at i is assigned to.
func arrayName(text string, i int) string {
	lo := i - 160
	if lo < 0 {
		lo = 0
	}
	pre := text[lo:i]
	if j := strings.LastIndexAny(pre, ";\n"); j >= 0 {
		pre = pre[j+1:]
	}
	ms := arrayAssign.FindAllStringSubmatchIndex(pre, -1)
	if len(ms) == 0 {
		return ""
	}
	m := ms[len(ms)-1]
	if !typeTail.MatchString(pre[m[1]:]) {
		return ""
	}
	return pre[m[2]:m[3]]
}
