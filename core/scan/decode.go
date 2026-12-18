package scan

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/hex"
	"github.com/theLabXHQ/jsift/core/textscan"
	"io"
	"mime/quotedprintable"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxDecodeDepth bounds nested decoding (base64 of base64 of ...).
var MaxDecodeDepth = 3

var (
	pctRun = regexp.MustCompile(`(?:%[0-9A-Fa-f]{2}){6,}`)
)

// decoded is a string obtained by decoding part of another.
type decoded struct {
	value string
	step  string // "base64", "percent", "hex"
}

// decodings returns the readable results of decoding encoded runs inside
// s: base64 (standard and URL-safe), percent-encoding and hex. It does not
// recurse; the caller does, up to MaxDecodeDepth.
// b64Runs is b64Run.FindAllString(s, n) without the regexp engine: the
// pattern is one character class repeated, so its leftmost-first matches
// are the maximal runs of that class at least 20 long, each with up to
// two "=" after it. A loop over the bytes finds the same runs several
// times faster, and this runs on every string a scan reads.
func b64Runs(s string, n int) []string {
	var out []string
	for i := 0; i < len(s) && len(out) < n; {
		if !b64Byte(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && b64Byte(s[j]) {
			j++
		}
		if j-i >= 20 {
			for k := 0; k < 2 && j < len(s) && s[j] == '='; k++ {
				j++
			}
			out = append(out, s[i:j])
		}
		i = j
	}
	return out
}

func b64Byte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '_' || c == '-'
}

func decodings(s string) []decoded {
	var out []decoded
	seen := map[string]bool{}
	add := func(v, step string) {
		if len(v) >= 8 && !seen[v] && readable(v) {
			seen[v] = true
			out = append(out, decoded{v, step})
		}
	}
	for _, m := range b64Runs(s, 64) {
		if isHexOnly(m) || !mixedB64(m) {
			continue // hex digests and identifiers are not base64 payloads
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(m); err == nil {
				add(string(b), "base64")
				// compressed payloads: Helm release secrets, k8s
				// annotations, bundled configs (H4sI..., eJ...)
				if z := inflate(b); z != "" {
					add(z, "base64+gzip")
				}
				if u := utf16Text(b); u != "" {
					add(u, "base64+utf16")
				}
				break
			}
		}
	}
	var pct []string
	if strings.Count(s, "%") >= 6 {
		pct = pctRun.FindAllString(s, 64)
	}
	for _, m := range pct {
		var b strings.Builder
		for i := 0; i+2 < len(m)+1; i += 3 {
			v, _ := hex.DecodeString(m[i+1 : i+3])
			b.Write(v)
		}
		add(strings.Replace(s, m, b.String(), 1), "percent")
	}
	// quoted-printable (mail, MIME parts): soft line breaks and =XX bytes
	// (a header says so, or soft breaks come with =XX bytes; PEM and base64
	// padding before a newline is not quoted-printable)
	soft := strings.Contains(s, "=\n") || strings.Contains(s, "=\r\n")
	if strings.Contains(strings.ToLower(s), "quoted-printable") || (soft && qpByte.MatchString(s)) {
		if b, err := io.ReadAll(io.LimitReader(quotedprintable.NewReader(strings.NewReader(s)), 1<<20)); err == nil && string(b) != s {
			add(string(b), "quoted-printable")
		}
	}
	for _, r := range textscan.HexRuns(s, 24, len(s), true, 64) {
		if b, err := hex.DecodeString(s[r[0]:r[1]]); err == nil {
			add(string(b), "hex")
		}
	}
	return out
}

func readable(v string) bool {
	if !utf8.ValidString(v) {
		return false
	}
	printable := 0
	for _, r := range v {
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r != 0x7f && r != 0xfffd) {
			printable++
		} else {
			return false
		}
	}
	return printable >= 8
}

func isHexOnly(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// mixedB64: base64 payloads mix cases and digits; long words do not.
func mixedB64(s string) bool {
	var u, l, d bool
	for _, c := range s {
		switch {
		case c >= 'A' && c <= 'Z':
			u = true
		case c >= 'a' && c <= 'z':
			l = true
		case c >= '0' && c <= '9':
			d = true
		}
	}
	return u && l && (d || len(s) >= 24)
}

var qpByte = regexp.MustCompile(`=[0-9A-F]{2}.*=[0-9A-F]{2}`)

// inflate returns the text of a gzip or zlib stream (capped at 4 MiB).
func inflate(b []byte) string {
	var r io.Reader
	switch {
	case len(b) > 18 && b[0] == 0x1f && b[1] == 0x8b:
		z, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return ""
		}
		r = z
	case len(b) > 6 && b[0] == 0x78 && (b[1] == 0x01 || b[1] == 0x5e || b[1] == 0x9c || b[1] == 0xda):
		z, err := zlib.NewReader(bytes.NewReader(b))
		if err != nil {
			return ""
		}
		r = z
	default:
		return ""
	}
	out, err := io.ReadAll(io.LimitReader(r, 4<<20))
	if err != nil && len(out) == 0 {
		return ""
	}
	return string(out)
}

// utf16Text decodes UTF-16 (LE or BE, BOM optional) when every other byte
// is zero: .NET and Windows strings, PowerShell -EncodedCommand.
func utf16Text(b []byte) string {
	if len(b) < 16 || len(b)%2 != 0 {
		return ""
	}
	le := b[0] == 0xff && b[1] == 0xfe
	be := b[0] == 0xfe && b[1] == 0xff
	if le || be {
		b = b[2:]
	} else {
		zOdd, zEven := 0, 0
		for i := 0; i+1 < len(b); i += 2 {
			if b[i] == 0 {
				zEven++
			}
			if b[i+1] == 0 {
				zOdd++
			}
		}
		n := len(b) / 2
		switch {
		case zOdd*10 >= n*9:
			le = true
		case zEven*10 >= n*9:
			be = true
		default:
			return ""
		}
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		if le {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		} else {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		}
	}
	return string(utf16.Decode(u))
}
