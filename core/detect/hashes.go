package detect

import (
	"regexp"
	"strings"
)

// Password hashes and other crackable credential material: Unix crypt,
// bcrypt/argon2/scrypt/PBKDF2 strings of web frameworks, LDAP and Dovecot
// schemes, database and network-device hashes, Windows/Kerberos material
// and the hashes cracking tools extract from wallets and documents
// (table in hashes_table.go). A few formats are not hashes at all and give
// the password away ({noop}, Cisco type 7, reversible Huawei ciphers) or
// can be used without cracking (NT hashes in pwdump lines).

type hashClass int

const (
	hashSlow  hashClass = iota // salted, deliberately slow: bcrypt, argon2, scrypt, PBKDF2, sha512crypt
	hashFast                   // fast or unsalted, or a captured challenge: md5crypt, MySQL, NetNTLM, Kerberos tickets
	hashTool                   // extracted by a cracking tool from a wallet, archive or document
	hashPlain                  // plaintext or usable as is
)

type hashFormat struct {
	id, name, kw, re, ex string
	class                hashClass
	mode                 string // hashcat mode
}

type compiledHash struct {
	hashFormat
	rx  *regexp.Regexp
	lit string   // case-sensitive literal prefix of the format
	kws []string // keywords (lower case)
}

// pairHash: two adjacent bytes as one of 4096 bits.
func pairHash(a, b byte) uint {
	return (uint(a)<<4 ^ uint(b)) & 4095
}

// hashBoundary keeps a format from matching inside a longer hash string
// ($1$ inside $SNMPv3$1$..., *HEX inside $keepass$*...).
func hashBoundary(re string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^A-Za-z0-9_$*./+=])(?P<secret>` + re + `)(?:[^A-Za-z0-9_$*./+=]|$)`)
}

var compiledHashes = func() []compiledHash {
	out := make([]compiledHash, 0, len(hashFormats))
	for _, f := range hashFormats {
		lit, _ := regexp.MustCompile(f.re).LiteralPrefix()
		out = append(out, compiledHash{f, hashBoundary(f.re), lit, strings.Split(f.kw, "|")})
	}
	return out
}()

// emptyDigests: MD4/NT, LM, MD5, SHA-1 and SHA-256 of the empty string.
var emptyDigests = []string{"31d6cfe0d16ae931b73c59d7e0c089c0", "aad3b435b51404eeaad3b435b51404ee", "d41d8cd98f00b204e9800998ecf8427e",
	"da39a3ee5e6b4b0d3255bfef95601890afd80709", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}

// emptyDigest: v is (or starts with) a digest of the empty string, which
// build caches and test fixtures are full of.
func emptyDigest(v string) bool {
	l := strings.ToLower(v)
	for _, d := range emptyDigests {
		if strings.HasPrefix(l, d[:min(len(d), len(l), 32)]) && len(l) >= 24 {
			return true
		}
	}
	return false
}

// emptyHashes: the LM and NT hashes of the empty password.
var emptyHashes = []string{"aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"}

func passwordHashes(in Input) []Span {
	low := asciiLower(in.Value) // same byte offsets as Value
	var spans []Span
	seen := map[[2]int]bool{}
	// byte pairs present in the input, hashed into 4096 bits: most
	// keywords start with $ { or :, which minified code is full of, and
	// the byte after tells them apart
	var has [256]bool
	var pairs [64]uint64
	for i := 0; i < len(low); i++ {
		has[low[i]] = true
		if i+1 < len(low) {
			h := pairHash(low[i], low[i+1])
			pairs[h>>6] |= 1 << (h & 63)
		}
	}
	for _, f := range compiledHashes {
		for _, kw := range f.kws {
			if len(kw) == 1 && !has[kw[0]] {
				continue
			}
			if len(kw) >= 2 {
				if h := pairHash(kw[0], kw[1]); pairs[h>>6]&(1<<(h&63)) == 0 {
					continue
				}
			}
			// run the format only on the lines that hold its keyword
			for from := 0; from < len(low); {
				i := strings.Index(low[from:], kw)
				if i < 0 {
					break
				}
				i += from
				ws := strings.LastIndexByte(low[:i], '\n') + 1
				if i-ws > 2048 {
					ws = i - 2048
				}
				we := len(low)
				if j := strings.IndexByte(low[i:], '\n'); j >= 0 {
					we = i + j
				}
				if we-i > 4096 {
					we = i + 4096
				}
				if len(f.lit) >= 2 && !strings.Contains(in.Value[ws:we], f.lit) || !mayMatch(f.rx, in.Value[ws:we]) {
					from = we + 1
					continue
				}
				for _, m := range f.rx.FindAllStringSubmatchIndex(in.Value[ws:we], -1) {
					s, e := ws+m[2], ws+m[3]
					if seen[[2]int{s, e}] {
						continue
					}
					seen[[2]int{s, e}] = true
					v := in.Value[s:e]
					if f.id == "pwdump-ntlm" && strings.HasSuffix(strings.ToLower(strings.TrimSuffix(v, ":::")), emptyHashes[0]) {
						continue
					}
					if f.id == "huawei-sha256" && !huaweiCipherBody(v) {
						continue
					}
					if exampleHash(v) {
						continue // libc self-tests, RFC and tool examples
					}
					spans = append(spans, Span{Start: s, End: e, Secret: v, Extra: map[string]string{"format": f.name, "format_id": f.id, "hashcat": f.mode}})
				}
				from = we + 1
			}
		}
	}
	// a wrapper ({bcrypt}$2a$..., #jbcrypt:$2a$...) is reported, not the
	// hash inside it
	out := spans[:0]
	for i, a := range spans {
		inner := false
		for j, b := range spans {
			if i != j && b.Start <= a.Start && a.End <= b.End && (b.End-b.Start > a.End-a.Start || j < i) {
				inner = true
				break
			}
		}
		if !inner {
			out = append(out, a)
		}
	}
	return out
}

var hashClassOf = func() map[string]hashClass {
	m := map[string]hashClass{}
	for _, f := range hashFormats {
		m[f.id] = f.class
	}
	return m
}()

func hashRefine(_ Input, sp Span) (Kind, Severity, string) {
	name := sp.Extra["format"]
	switch hashClassOf[sp.Extra["format_id"]] {
	case hashPlain:
		return Secret, High, name + ": not a one-way hash; the password can be read back or the hash used as is (pass-the-hash)."
	case hashFast:
		return Review, Medium, name + ": fast to crack offline; weak and medium passwords fall to a wordlist."
	case hashTool:
		return Review, Low, name + ": hash extracted by a cracking tool; the protected file or wallet opens if the password is weak."
	}
	return Review, Low, name + ": a slow salted hash; only weak passwords crack. Check where it is exposed."
}

// bare hex hashes need a key that says what they are
var (
	hexHash      = regexp.MustCompile(`^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$`)
	ntHashKey    = regexp.MustCompile(`(?i)(?:^|[_\-.])(?:nt_?hash|ntlm(?:_?hash)?|nthash|lm_?hash)$`)
	pwHashKey    = regexp.MustCompile(`(?i)(?:pass(?:word)?|passwd|pwd)[_\-.]?(?:hash|digest|md5|sha1|sha256|sha512)|(?:hashed|encrypted|crypted)[_\-.]?pass(?:word)?`)
	aspnetV2Hash = regexp.MustCompile(`^A[A-P][A-Za-z0-9+/]{64}==$`)
)

func keyedHash(in Input) []Span {
	if in.Raw || in.Key == "" {
		return nil
	}
	v := strings.TrimSpace(in.Value)
	k := lastSegment(in.Key)
	switch {
	case hexHash.MatchString(v) && (ntHashKey.MatchString(k) || pwHashKey.MatchString(k)):
	case aspnetV2Hash.MatchString(v) && strings.EqualFold(k, "PasswordHash"):
	default:
		return nil
	}
	if emptyDigest(v) || Entropy(v) < 3 {
		return nil // hashes of the empty string
	}
	return []Span{{Start: 0, End: len(in.Value), Secret: in.Value}}
}

func init() {
	var ex []Example
	for _, f := range compiledHashes {
		v := strings.ReplaceAll(f.ex, "`", "")
		m := f.rx.FindStringSubmatch(v)
		if m == nil || len(m[1]) > 400 || exampleHash(m[1]) {
			continue // very long tool hashes are cut in reports
		}
		ex = append(ex, Example{JS: "var h = `" + v + "`;", Want: m[1]})
	}
	Register(&Detector{
		ID: "password-hash", Name: "Password hash or crackable credential", Kind: Review, Severity: Low,
		Match: passwordHashes, Refine: hashRefine, Redact: [2]int{6, 2},
		Keywords: hashKeywords(),
		Source:   "https://hashcat.net/wiki/doku.php?id=example_hashes",
		Examples: ex,
	})
	nt := "8846f7eaee8fb117ad06bdd830b7586c"
	Register(&Detector{
		ID: "keyed-password-hash", Name: "Password hash (named by its key)", Kind: Review, Severity: Medium,
		Match: keyedHash, Redact: [2]int{4, 2},
		CheckNote: "An unsalted hex hash under a password-hash name: NT hashes work for pass-the-hash, and fast hashes crack quickly.",
		Source:    "https://hashcat.net/wiki/doku.php?id=example_hashes",
		Examples:  []Example{{`var cfg = {nt_hash: "` + nt + `"};`, nt}},
	})
}

func hashKeywords() []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range hashFormats {
		for _, kw := range strings.Split(f.kw, "|") {
			if !seen[kw] {
				seen[kw] = true
				out = append(out, kw)
			}
		}
	}
	return out
}

// asciiLower lower-cases ASCII letters only, so offsets stay valid.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// exampleHash: published test vectors (glibc/musl crypt self-tests,
// hashcat example hashes, passlib docs) that ship inside libraries.
func exampleHash(v string) bool {
	l := strings.ToLower(v)
	for _, m := range []string{"$abcd0123$", "$abc0123456789$", "$saltstring", "rounds=1234$", "rounds=10$roundstoolow", "hashcat", "$rounds=5000$toolongsaltstring",
		"$usesomesillystri", "$1$saltstri", "$5$saltstri", "$6$saltstri"} {
		if strings.Contains(l, m) {
			return true
		}
	}
	return false
}

// huaweiCipherBody: a Huawei/H3C config cipher (%^%#...%^%# or %$%$...%$%$)
// is a short run of the whole printable range, letters of both cases
// included. A long run of a few punctuation characters between the same
// markers is encoded data in a bundle (a glyph or emoji table), not a
// cipher.
func huaweiCipherBody(v string) bool {
	if len(v) < 8 {
		return false
	}
	body := v[4 : len(v)-4]
	if len(body) > 160 {
		return false
	}
	var lower, upper bool
	for i := 0; i < len(body); i++ {
		c := body[i]
		lower = lower || c >= 'a' && c <= 'z'
		upper = upper || c >= 'A' && c <= 'Z'
	}
	return lower && upper
}
