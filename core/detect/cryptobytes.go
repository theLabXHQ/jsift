package detect

import (
	"encoding/base64"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Hard-coded symmetric keys written as byte literals in C/C++, Java, Go and
// similar: a crypto-key-named variable set to a 16-, 24- or 32-byte array
// of hex or decimal bytes, or a "\xNN"-escaped string of that length. The
// length restriction (AES/ChaCha key sizes) skips S-boxes (256) and key
// schedules (176/240/256); an entropy floor skips constant and padding
// arrays. The name must say key/secret/aes/chacha/sm4 and not iv/nonce/salt
// (those are public).

var (
	// a crypto-key name, as a C/Java identifier or an object key just
	// before the literal
	cryptoKeyName = regexp.MustCompile(`(?i)\b([A-Za-z0-9_]*(?:key|secret|aeskey|chacha|sm4|cryptkey|masterkey|enckey|deskey|pass)[A-Za-z0-9_]*)\b`)
	// a name that names key material specifically (not a bare "key"/"hash",
	// which also fit a digest or commit): used for the hex-string form.
	strongCryptoName = regexp.MustCompile(`(?i)(?:priv|secret|aes|chacha|cipher|encrypt|symmetric|master|blowfish|twofish|sm4|des|rc4|hmac|signing)[a-z0-9_]*key|key[a-z0-9_]*(?:priv|secret|aes|chacha|cipher|encrypt|symmetric|master)|private[_-]?key|secret[_-]?key|encryption[_-]?key`)
	notKeyMaterial   = regexp.MustCompile(`(?i)keyboard|keyword|keystroke|hotkey|keycode|keypath|keyname|keystore|monkey|donkey|pubkey|public_?key|key_?id|keyid|lowkey|turkey`)
	hexByteArray     = regexp.MustCompile(`[\[{]\s*(?:0[xX][0-9a-fA-F]{1,2}\s*,\s*){7,63}0[xX][0-9a-fA-F]{1,2}\s*,?\s*[\]}]`)
	decByteArray     = regexp.MustCompile(`[\[{]\s*(?:\d{1,3}\s*,\s*){7,63}\d{1,3}\s*,?\s*[\]}]`)
	xEscapedStr      = regexp.MustCompile(`"((?:\\x[0-9a-fA-F]{2}){16,32})"`)
	hexLiteralKey    = regexp.MustCompile(`0[xX]([0-9a-fA-F]{32}|[0-9a-fA-F]{48}|[0-9a-fA-F]{64})\b`)
)

func keyBytesLen(n int) bool { return n == 16 || n == 24 || n == 32 }

// bytesRandom reports a byte slice that looks like key material: enough
// distinct values and Shannon entropy, not a run of one value or a counter.
func bytesRandom(b []byte) bool {
	if !keyBytesLen(len(b)) {
		return false
	}
	seen := map[byte]bool{}
	for _, c := range b {
		seen[c] = true
	}
	if len(seen) < len(b)*3/4 {
		return false // repeats: padding, a counter, or a lookup row
	}
	var freq [256]int
	for _, c := range b {
		freq[c]++
	}
	var h float64
	n := float64(len(b))
	for _, f := range freq {
		if f > 0 {
			p := float64(f) / n
			h -= p * math.Log2(p)
		}
	}
	if h < 3.5 {
		return false
	}
	// reject a plain ascending or descending sequence
	asc, desc := true, true
	for i := 1; i < len(b); i++ {
		if b[i] != b[i-1]+1 {
			asc = false
		}
		if b[i] != b[i-1]-1 {
			desc = false
		}
	}
	return !asc && !desc
}

// nameNear reports whether a crypto-key name sits within 80 bytes before
// the literal at off (skipping the type and brackets of a declaration).
func nameNear(s string, off int) bool {
	lo := off - 80
	if lo < 0 {
		lo = 0
	}
	win := s[lo:off]
	loc := cryptoKeyName.FindAllString(win, -1)
	for i := len(loc) - 1; i >= 0; i-- {
		if !notKeyMaterial.MatchString(loc[i]) {
			return true
		}
	}
	return false
}

func parseHexBytes(lit string) []byte {
	var b []byte
	for _, f := range strings.Split(strings.Trim(lit, "[]{} \t\r\n"), ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(f, "0x"), "0X"), 16, 16)
		if err != nil || n > 255 {
			return nil
		}
		b = append(b, byte(n))
	}
	return b
}

func parseDecBytes(lit string) []byte {
	var b []byte
	for _, f := range strings.Split(strings.Trim(lit, "[]{} \t\r\n"), ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 || n > 255 {
			return nil
		}
		b = append(b, byte(n))
	}
	return b
}

func parseXBytes(s string) []byte {
	var b []byte
	for i := 0; i+4 <= len(s); i += 4 {
		n, err := strconv.ParseUint(s[i+2:i+4], 16, 16)
		if err != nil {
			return nil
		}
		b = append(b, byte(n))
	}
	return b
}

func isHexRun(s string) bool {
	if n := len(s); n != 32 && n != 48 && n != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// looksBase64 reports a bare base64 token of the length a 16/24/32-byte key
// encodes to (padded or raw, standard or URL alphabet). Nothing else.
func looksBase64(s string) bool {
	switch len(s) {
	case 22, 24, 32, 43, 44: // 16B(22/24), 24B(32), 32B(43/44)
	default:
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '+' || c == '/' || c == '-' || c == '_' || c == '=' {
			continue
		}
		return false
	}
	return true
}

// decodeBase64Key decodes s under each base64 alphabet and returns the bytes
// only when they number 16, 24 or 32 (a symmetric key size).
func decodeBase64Key(s string) []byte {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && keyBytesLen(len(b)) {
			return b
		}
	}
	return nil
}

func parseHexRun(s string) []byte {
	if len(s)%2 != 0 {
		return nil
	}
	b := make([]byte, len(s)/2)
	for i := 0; i < len(b); i++ {
		n, err := strconv.ParseUint(s[2*i:2*i+2], 16, 16)
		if err != nil {
			return nil
		}
		b[i] = byte(n)
	}
	return b
}

// hasCryptoWord is cryptoKeyName.MatchString without the regex: an
// identifier holding one of its words exists exactly when the lower-cased
// text holds the word (the identifier extends to the word boundaries).
// The regex tried every position of large files.
func hasCryptoWord(lower string) bool {
	return strings.Contains(lower, "key") || strings.Contains(lower, "secret") || strings.Contains(lower, "pass") ||
		strings.Contains(lower, "chacha") || strings.Contains(lower, "sm4")
}

func cryptoByteKey(in Input) []Span {
	var out []Span
	// a hex string under a strong key-material name (structured scan): the
	// whole value is the key. Checked first, cheaply, on the short key name.
	// every name strongCryptoName accepts holds "key"
	if containsFold(in.Key, "key") && strongCryptoName.MatchString(in.Key) && !containsFold(in.Key, "fingerprint") && !identLike(in.Value) {
		if isHexRun(in.Value) {
			if b := parseHexRun(in.Value); bytesRandom(b) {
				out = append(out, Span{Start: 0, End: len(in.Value), Secret: in.Value})
			}
		} else if looksBase64(in.Value) {
			if b := decodeBase64Key(in.Value); bytesRandom(b) {
				out = append(out, Span{Start: 0, End: len(in.Value), Secret: in.Value})
			}
		}
	}
	// the array, literal and \x forms need a key-material name in the value
	// itself (nameNear). Without one, skip the four regex scans.
	if !hasCryptoWord(in.Lower()) {
		return out
	}
	add := func(start, end int, b []byte) {
		if b != nil && bytesRandom(b) && nameNear(in.Value, start) {
			out = append(out, Span{Start: start, End: end, Secret: in.Value[start:end]})
		}
	}
	if strings.ContainsAny(in.Value, "{[") {
		for _, m := range bracketSpans(in.Value, 7, hexByteArrayFull) {
			add(m[0], m[1], parseHexBytes(in.Value[m[0]:m[1]]))
		}
		for _, m := range bracketSpans(in.Value, 7, decByteArrayFull) {
			add(m[0], m[1], parseDecBytes(in.Value[m[0]:m[1]]))
		}
	}
	if strings.Contains(in.Value, `\x`) {
		for _, m := range xEscapedStr.FindAllStringSubmatchIndex(in.Value, -1) {
			add(m[0], m[1], parseXBytes(in.Value[m[2]:m[3]]))
		}
	}
	// a key as one hex literal: 0xABCD... (the name is read from nearby text)
	if !strings.Contains(in.Value, "0x") && !strings.Contains(in.Value, "0X") {
		return out
	}
	for _, m := range hexLiteralKey.FindAllStringSubmatchIndex(in.Value, -1) {
		if b := parseHexRun(in.Value[m[2]:m[3]]); b != nil {
			add(m[0], m[1], b)
		}
	}
	return out
}

func init() {
	Register(&Detector{
		ID: "crypto-key-byte-array", Name: "Hard-coded symmetric or private key", Kind: Secret, Severity: High,
		// structural markers gate the array/literal forms; the crypto words
		// gate the hex-string form on the key name (CtxKeywords)
		Keywords:    []string{"0x", "\\x", "{", "[", "priv", "secret", "aes", "cipher", "encrypt", "chacha", "symmetric", "master", "signing", "crypt"},
		CtxKeywords: true,
		Match:       cryptoByteKey,
		Redact:      [2]int{4, 2},
		CheckNote:   "A 16/24/32-byte key written as a byte array, escaped string, hex string or base64, under a key-material name. No provider to check.",
		Source:      "https://cwe.mitre.org/data/definitions/321.html",
		Examples: []Example{
			{`byte aesKey[16] = {0x7a,0x1b,0x2c,0x3d,0x4e,0x5f,0x60,0x71,0x82,0x93,0xa4,0xb5,0xc6,0xd7,0xe8,0x8f};`, `{0x7a,0x1b,0x2c,0x3d,0x4e,0x5f,0x60,0x71,0x82,0x93,0xa4,0xb5,0xc6,0xd7,0xe8,0x8f}`},
			{`static const char *secretKey = "\x7a\x1b\x2c\x3d\x4e\x5f\x60\x71\x82\x93\xa4\xb5\xc6\xd7\xe8\xd6";`, `"\x7a\x1b\x2c\x3d\x4e\x5f\x60\x71\x82\x93\xa4\xb5\xc6\xd7\xe8\xd6"`},
		},
	})
}

var (
	hexByteArrayFull = regexp.MustCompile(`^(?:` + hexByteArray.String() + `)$`)
	decByteArrayFull = regexp.MustCompile(`^(?:` + decByteArray.String() + `)$`)
)

// bracketSpans is FindAllStringIndex for a pattern that opens with "[" or
// "{", holds no bracket in its body and closes with "]" or "}": a match
// starting at a bracket can only end at the first closing bracket after
// it, so only that span is handed to full (the pattern anchored at both
// ends), and only when it has the commas the pattern requires. Spans
// found this way are the ones the unanchored scan finds, without trying
// the pattern at every position.
func bracketSpans(v string, commas int, full *regexp.Regexp) [][]int {
	var out [][]int
	for i := 0; i < len(v); i++ {
		if c := v[i]; c != '[' && c != '{' {
			continue
		}
		j := strings.IndexAny(v[i+1:], "]}")
		if j < 0 {
			break
		}
		end := i + 1 + j + 1
		if strings.Count(v[i:end], ",") >= commas && full.MatchString(v[i:end]) {
			out = append(out, []int{i, end})
			i = end - 1
		}
	}
	return out
}

// containsFold is strings.Contains ignoring ASCII case, without
// lower-casing a copy.
func containsFold(s, sub string) bool {
	n := len(sub)
	for i := 0; i+n <= len(s); i++ {
		if strings.EqualFold(s[i:i+n], sub) {
			return true
		}
	}
	return false
}

// identLike: a name or a path written where a key could be - a key's
// label (BOB_cf_brainpoolP320t1), a kebab-case name (dek-source-aes-gcm-key),
// a file (/etc/letsencrypt/live/), an environment variable. Two or more
// separators, every segment a word that starts with a letter, and one of
// them three letters of a single case or more. Random base64 that happens
// to hold two separators rarely has a whole segment like that.
func identLike(v string) bool {
	seps := strings.Count(v, "_") + strings.Count(v, "-") + strings.Count(v, "/") + strings.Count(v, ".")
	if seps < 2 {
		return false
	}
	word := false
	for _, seg := range strings.FieldsFunc(v, func(r rune) bool { return r == '_' || r == '-' || r == '/' || r == '.' }) {
		c := seg[0]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
		if len(seg) >= 3 && (seg == strings.ToLower(seg) || seg == strings.ToUpper(seg)) && strings.IndexFunc(seg, func(r rune) bool { return r < 'A' || r > 'z' || (r > 'Z' && r < 'a') }) < 0 {
			word = true
		}
	}
	return word
}
