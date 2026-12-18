package detect

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"regexp"
	"strconv"
	"strings"
)

// Offline checksums of token formats that always carry one. Algorithms
// and test vectors from the issuers' sources: GitLab routable_token.rb,
// Grafana tokengen.go, Atlassian/CredSweeper, BIP-173 for age.

// atlassianCRC: ATATT3/ATCTT3/ATBB tokens end in the CRC32 of everything
// before, as 8 hex digits.
func atlassianCRC(tok string) bool {
	if !strings.HasPrefix(tok, "ATATT3") && !strings.HasPrefix(tok, "ATCTT3") && !strings.HasPrefix(tok, "ATBB") {
		return true // BBDC- and other variants carry no checksum
	}
	if len(tok) < 12 {
		return false
	}
	body, ck := tok[:len(tok)-8], strings.ToLower(tok[len(tok)-8:])
	return fmt.Sprintf("%08x", crc32.ChecksumIEEE([]byte(body))) == ck
}

// withAtlassianCRC appends a valid checksum (for examples).
func withAtlassianCRC(body string) string {
	return body + fmt.Sprintf("%08X", crc32.ChecksumIEEE([]byte(body)))
}

// grafanaCRC: glsa_<secret32>_<hex8>, hex of the little-endian CRC32 of
// "glsa_<secret32>". glc_ Cloud tokens have none.
func grafanaCRC(tok string) bool {
	if !strings.HasPrefix(tok, "glsa_") {
		return true
	}
	i := strings.LastIndexByte(tok, '_')
	if i <= 5 || len(tok)-i-1 != 8 {
		return false
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], crc32.ChecksumIEEE([]byte(tok[:i])))
	return fmt.Sprintf("%x", b[:]) == strings.ToLower(tok[i+1:])
}

func withGrafanaCRC(body string) string {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], crc32.ChecksumIEEE([]byte(body)))
	return body + "_" + fmt.Sprintf("%x", b[:])
}

// gitlabRoutable checks routable GitLab tokens (prefix + base64url payload
// + ".01." + base36 length + base36 CRC32 of everything before, 7 chars).
// Legacy tokens without the ".01." part have no checksum.
func gitlabRoutable(tok string) bool {
	dot := strings.Index(tok, ".")
	if dot < 0 {
		return true
	}
	if len(tok) < dot+1+2+1+2+7 {
		return false
	}
	ck := tok[len(tok)-7:]
	s := tok[:len(tok)-7]
	want := strconv.FormatUint(uint64(crc32.ChecksumIEEE([]byte(s))), 36)
	if len(want) < 7 {
		want = strings.Repeat("0", 7-len(want)) + want
	}
	if want != ck {
		return false
	}
	// length field: base36(len(payload)) right before the checksum
	dash := strings.IndexByte(tok, '-')
	if dash < 0 || dash > dot {
		return false
	}
	payload := tok[dash+1 : dot]
	n, err := strconv.ParseUint(s[len(s)-2:], 36, 32)
	if err != nil || int(n) != len(payload) {
		return false
	}
	// structure: raw = 16 random bytes || routing || byte(len(routing))
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || len(raw) < 17 {
		return false
	}
	l := int(raw[len(raw)-1])
	return len(raw) == 17+l
}

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// ageSecretKey checks the bech32 checksum of AGE-SECRET-KEY-1... and that
// the data is a 32-byte key.
func ageSecretKey(tok string) bool {
	if strings.ToUpper(tok) != tok {
		return false // mixed case is invalid bech32
	}
	s := strings.ToLower(tok)
	sep := strings.LastIndexByte(s, '1')
	if sep < 1 || len(s)-sep-1 < 7 {
		return false
	}
	hrp, data := s[:sep], s[sep+1:]
	vals := make([]int, 0, len(hrp)*2+1+len(data))
	for i := 0; i < len(hrp); i++ {
		vals = append(vals, int(hrp[i]>>5))
	}
	vals = append(vals, 0)
	for i := 0; i < len(hrp); i++ {
		vals = append(vals, int(hrp[i]&31))
	}
	dv := make([]int, len(data))
	for i := 0; i < len(data); i++ {
		v := strings.IndexByte(bech32Charset, data[i])
		if v < 0 {
			return false
		}
		dv[i] = v
	}
	vals = append(vals, dv...)
	if bech32Polymod(vals) != 1 {
		return false
	}
	// 5-bit groups to bytes: exactly 32 bytes, zero padding
	acc, bits, n := 0, 0, 0
	for _, v := range dv[:len(dv)-6] {
		acc = acc<<5 | v
		bits += 5
		for bits >= 8 {
			bits -= 8
			n++
		}
	}
	return n == 32 && bits < 5 && acc&((1<<bits)-1) == 0
}

func bech32Polymod(vals []int) int {
	gen := [5]int{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := 1
	for _, v := range vals {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ v
		for i := 0; i < 5; i++ {
			if (top>>i)&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

var (
	ghShape   = regexp.MustCompile(`^(?:ghr_[A-Za-z0-9]{76}|gh[pour]_[A-Za-z0-9]{36}|npm_[A-Za-z0-9]{36})$`)
	glsaShape = regexp.MustCompile(`^glsa_[A-Za-z0-9]{32}_[a-f0-9]{8}$`)
	atlShape  = regexp.MustCompile(`^(?:AT(?:ATT|CTT)3xFfG[A-Za-z0-9_\-=]{100,}|ATBB[A-Za-z0-9]{32})$`)
)

// FailsKnownChecksum: v has the exact shape of a format that always
// carries a checksum, and the checksum is wrong. Such a value is a
// fixture or a decoy, whatever detector looks at it.
func FailsKnownChecksum(v string) bool {
	switch {
	case ghShape.MatchString(v):
		return !crc32Base62(v)
	case glsaShape.MatchString(v):
		return !grafanaCRC(v)
	case atlShape.MatchString(v):
		return !atlassianCRC(v)
	case strings.HasPrefix(v, "AGE-SECRET-KEY-1") && len(v) == 74:
		return !ageSecretKey(v)
	}
	return false
}

// ageExample encodes 32 bytes as a checksum-valid AGE-SECRET-KEY-1... (for
// examples and tests only).
func ageExample(seed string) string {
	data := []byte(seed)[:32]
	var five []int
	acc, bits := 0, 0
	for _, b := range data {
		acc = acc<<8 | int(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			five = append(five, (acc>>bits)&31)
		}
	}
	if bits > 0 {
		five = append(five, (acc<<(5-bits))&31)
	}
	hrp := "age-secret-key-"
	vals := []int{}
	for i := 0; i < len(hrp); i++ {
		vals = append(vals, int(hrp[i]>>5))
	}
	vals = append(vals, 0)
	for i := 0; i < len(hrp); i++ {
		vals = append(vals, int(hrp[i]&31))
	}
	vals = append(vals, five...)
	vals = append(vals, 0, 0, 0, 0, 0, 0)
	pm := bech32Polymod(vals) ^ 1
	var b strings.Builder
	b.WriteString(hrp + "1")
	for _, v := range five {
		b.WriteByte(bech32Charset[v])
	}
	for i := 0; i < 6; i++ {
		b.WriteByte(bech32Charset[(pm>>(5*(5-i)))&31])
	}
	return strings.ToUpper(b.String())
}

// natsSeed checks a NATS nkey seed: base32 of a two-byte prefix (seed
// marker and key type), 32 seed bytes and a little-endian CRC-16/XMODEM
// of everything before it (github.com/nats-io/nkeys).
func natsSeed(tok string) bool {
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(tok)
	if err != nil || len(b) != 36 || b[0]>>3 != 18 {
		return false
	}
	switch (b[0]&7)<<5 | b[1]>>3 {
	case 20 << 3, 0, 14 << 3, 13 << 3, 2 << 3, 23 << 3, 15 << 3: // user, account, operator, server, cluster, curve, private
	default:
		return false
	}
	return crc16x(b[:34]) == uint16(b[34])|uint16(b[35])<<8
}

func crc16x(b []byte) uint16 {
	var c uint16
	for _, x := range b {
		c ^= uint16(x) << 8
		for i := 0; i < 8; i++ {
			if c&0x8000 != 0 {
				c = c<<1 ^ 0x1021
			} else {
				c <<= 1
			}
		}
	}
	return c
}

// natsExample builds a valid user seed from 32 example bytes.
func natsExample(seed string) string {
	raw := append([]byte{18<<3 | (20<<3)>>5, (20 << 3 & 31) << 3}, []byte(seed)[:32]...)
	c := crc16x(raw)
	raw = append(raw, byte(c), byte(c>>8))
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
}
