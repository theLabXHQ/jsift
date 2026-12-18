package detect

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	_ "embed"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

// Wallet keys, seed phrases and other cryptographic secrets. Most formats
// carry a checksum (base58check, bech32, CRC16, a BIP39 checksum word) or
// can be checked for internal consistency (an Ed25519 keypair whose second
// half is the public key of the first), so they are reported with no
// context. Formats and test vectors from the standards (BIP-32/39/173,
// RFC 8032) and the wallets' own sources.

// ---- base58 ----

const (
	b58Bitcoin = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	b58Ripple  = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
)

func b58decode(s, alpha string) ([]byte, bool) {
	if s == "" {
		return nil, false
	}
	n := new(big.Int)
	base := big.NewInt(58)
	for i := 0; i < len(s); i++ {
		d := strings.IndexByte(alpha, s[i])
		if d < 0 {
			return nil, false
		}
		n.Mul(n, base)
		n.Add(n, big.NewInt(int64(d)))
	}
	out := n.Bytes()
	zeros := 0
	for zeros < len(s) && s[zeros] == alpha[0] {
		zeros++
	}
	return append(make([]byte, zeros), out...), true
}

func dsha256(b []byte) []byte {
	h := sha256.Sum256(b)
	h = sha256.Sum256(h[:])
	return h[:]
}

// b58check decodes base58check and returns the payload (version included).
func b58check(s, alpha string) ([]byte, bool) {
	b, ok := b58decode(s, alpha)
	if !ok || len(b) < 5 {
		return nil, false
	}
	p, c := b[:len(b)-4], b[len(b)-4:]
	if string(dsha256(p)[:4]) != string(c) {
		return nil, false
	}
	return p, true
}

func b58encodeCheck(p []byte, alpha string) string {
	b := append(append([]byte{}, p...), dsha256(p)[:4]...)
	n := new(big.Int).SetBytes(b)
	var out []byte
	m := new(big.Int)
	base := big.NewInt(58)
	for n.Sign() > 0 {
		n.DivMod(n, base, m)
		out = append(out, alpha[m.Int64()])
	}
	for _, x := range b {
		if x != 0 {
			break
		}
		out = append(out, alpha[0])
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

// wifVersions: WIF version bytes of Bitcoin and common forks.
var wifVersions = map[byte]string{0x80: "Bitcoin", 0xef: "Bitcoin testnet", 0xb0: "Litecoin", 0x9e: "Dogecoin", 0xcc: "Dash", 0xbc: "Zcash/Bitcoin Gold"}

// wifKey: a WIF private key with a valid checksum (33 or 34-byte payload).
func wifKey(s string) bool {
	p, ok := b58check(s, b58Bitcoin)
	if !ok || !(len(p) == 33 || len(p) == 34 && p[33] == 0x01) {
		return false
	}
	_, known := wifVersions[p[0]]
	return known
}

// bip32Versions: version bytes of extended private keys.
var bip32Versions = map[uint32]bool{0x0488ADE4: true, 0x049D7878: true, 0x04B2430C: true, 0x04358394: true,
	0x044A4E28: true, 0x045F18BC: true, 0x0295B005: true, 0x02AA7A99: true, 0x019D9CFE: true, 0x02FAC398: true}

func bip32Private(s string) bool {
	p, ok := b58check(s, b58Bitcoin)
	return ok && len(p) == 78 && bip32Versions[binary.BigEndian.Uint32(p)] && p[45] == 0
}

func bip38Key(s string) bool {
	p, ok := b58check(s, b58Bitcoin)
	return ok && len(p) == 39 && p[0] == 0x01 && (p[1] == 0x42 || p[1] == 0x43)
}

// tezosKey: edsk/spsk/p2sk secret keys (base58check with fixed prefixes).
func tezosKey(s string) bool {
	p, ok := b58check(s, b58Bitcoin)
	if !ok {
		return false
	}
	switch {
	case len(p) == 36 && string(p[:4]) == "\x0d\x0f\x3a\x07": // edsk seed
	case len(p) == 68 && string(p[:4]) == "\x2b\xf6\x4e\x07": // edsk full
	case len(p) == 36 && string(p[:4]) == "\x11\xa2\xe0\xc9": // spsk
	case len(p) == 36 && string(p[:4]) == "\x10\x51\xee\xbd": // p2sk
	default:
		return false
	}
	return true
}

// xrplSeed: an XRP Ledger family seed (secp256k1 "s..." or ed25519 "sEd...").
func xrplSeed(s string) bool {
	p, ok := b58check(s, b58Ripple)
	return ok && (len(p) == 17 && p[0] == 0x21 || len(p) == 19 && string(p[:3]) == "\x01\xe1\x4b")
}

// avalancheKey: PrivateKey-<cb58>, cb58 = base58(payload || sha256(payload)[28:]).
func avalancheKey(s string) bool {
	b, ok := b58decode(strings.TrimPrefix(s, "PrivateKey-"), b58Bitcoin)
	if !ok || len(b) != 36 {
		return false
	}
	h := sha256.Sum256(b[:32])
	return string(h[28:]) == string(b[32:])
}

// matrixRecoveryKey: base58 of 0x8B 0x01, 32 key bytes and a parity byte
// (XOR of everything is zero), printed in groups of four.
func matrixRecoveryKey(s string) bool {
	b, ok := b58decode(strings.ReplaceAll(s, " ", ""), b58Bitcoin)
	if !ok || len(b) != 35 || b[0] != 0x8b || b[1] != 0x01 {
		return false
	}
	var x byte
	for _, c := range b {
		x ^= c
	}
	return x == 0
}

// ---- bech32 ----

// bech32Data decodes a bech32/bech32m string of any length; it returns the
// human-readable part and the payload converted to bytes.
func bech32Data(s string) (string, []byte, bool) {
	if strings.ToLower(s) != s && strings.ToUpper(s) != s {
		return "", nil, false
	}
	s = strings.ToLower(s)
	sep := strings.LastIndexByte(s, '1')
	if sep < 1 || len(s)-sep-1 < 7 {
		return "", nil, false
	}
	hrp, data := s[:sep], s[sep+1:]
	const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	vals := make([]int, 0, len(hrp)*2+1+len(data))
	for i := 0; i < len(hrp); i++ {
		vals = append(vals, int(hrp[i]>>5))
	}
	vals = append(vals, 0)
	for i := 0; i < len(hrp); i++ {
		vals = append(vals, int(hrp[i]&31))
	}
	d := make([]int, len(data))
	for i := 0; i < len(data); i++ {
		v := strings.IndexByte(charset, data[i])
		if v < 0 {
			return "", nil, false
		}
		d[i] = v
	}
	pm := bech32Polymod(append(vals, d...))
	if pm != 1 && pm != 0x2bc830a3 {
		return "", nil, false
	}
	five := d[:len(d)-6]
	var out []byte
	acc, bits := 0, 0
	for _, v := range five {
		acc = acc<<5 | v
		bits += 5
		for bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
		}
		acc &= 1<<bits - 1
	}
	return hrp, out, true
}

func bech32Key(hrpOK func(string) bool, sizes ...int) func(string) bool {
	return func(s string) bool {
		hrp, b, ok := bech32Data(s)
		if !ok || !hrpOK(hrp) {
			return false
		}
		for _, n := range sizes {
			if len(b) == n {
				return true
			}
		}
		return len(sizes) == 0
	}
}

func bech32Encode(hrp string, data []byte) string {
	const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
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
	vals := []int{}
	for i := 0; i < len(hrp); i++ {
		vals = append(vals, int(hrp[i]>>5))
	}
	vals = append(vals, 0)
	for i := 0; i < len(hrp); i++ {
		vals = append(vals, int(hrp[i]&31))
	}
	vals = append(append(vals, five...), 0, 0, 0, 0, 0, 0)
	pm := bech32Polymod(vals) ^ 1
	var sb strings.Builder
	sb.WriteString(hrp + "1")
	for _, v := range five {
		sb.WriteByte(charset[v])
	}
	for i := 0; i < 6; i++ {
		sb.WriteByte(charset[(pm>>uint(5*(5-i)))&31])
	}
	return sb.String()
}

// ---- Stellar ----

// stellarSeed: StrKey secret seed: base32(0x90 || 32 bytes || CRC16-XModem LE).
func stellarSeed(s string) bool {
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil || len(b) != 35 || b[0] != 18<<3 {
		return false
	}
	return crc16x(b[:33]) == uint16(b[33])|uint16(b[34])<<8
}

func stellarExample(seed []byte) string {
	raw := append([]byte{18 << 3}, seed[:32]...)
	c := crc16x(raw)
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(append(raw, byte(c), byte(c>>8)))
}

// ---- Ed25519 keypairs ----

// ed25519Pair: 64 bytes whose second half is the Ed25519 public key of the
// first half (Solana, NEAR, Tendermint, libsodium secret keys).
func ed25519Pair(b []byte) bool {
	if len(b) != 64 {
		return false
	}
	pub := ed25519.NewKeyFromSeed(b[:32]).Public().(ed25519.PublicKey)
	return string(pub) == string(b[32:])
}

var solanaArrayRe = regexp.MustCompile(`\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]`)

func solanaArray(in Input) []Span {
	var out []Span
	for _, m := range solanaArrayRe.FindAllStringIndex(in.Value, -1) {
		s := in.Value[m[0]:m[1]]
		var b []byte
		for _, f := range strings.Split(strings.Trim(s, "[] \t\r\n"), ",") {
			n, err := strconv.Atoi(strings.TrimSpace(f))
			if err != nil || n > 255 {
				b = nil
				break
			}
			b = append(b, byte(n))
		}
		if ed25519Pair(b) {
			out = append(out, Span{Start: m[0], End: m[1], Secret: s})
		}
	}
	return out
}

// ed25519Encoded: a base58, base64 or hex string of a 64-byte Ed25519 keypair.
func ed25519Encoded(s string) bool {
	s = strings.TrimPrefix(s, "ed25519:")
	if b, ok := b58decode(s, b58Bitcoin); ok && ed25519Pair(b) {
		return true
	}
	if b, err := decodeAnyB64(s); err == nil && ed25519Pair(b) {
		return true
	}
	if b, err := hex.DecodeString(strings.TrimPrefix(s, "0x")); err == nil && ed25519Pair(b) {
		return true
	}
	return false
}

func solanaExample(seed []byte) []byte {
	return ed25519.NewKeyFromSeed(seed[:32])
}

// ---- BIP39 / Electrum seed phrases ----

//go:embed bip39_english.txt
var bip39Text string

var bip39Index = func() map[string]int {
	m := map[string]int{}
	for i, w := range strings.Fields(bip39Text) {
		m[w] = i
	}
	return m
}()

// bip39Valid checks the word count and the checksum bits of a phrase.
func bip39Valid(words []string) bool {
	n := len(words)
	if n%3 != 0 || n < 12 || n > 24 {
		return false
	}
	bits := new(big.Int)
	for _, w := range words {
		i, ok := bip39Index[w]
		if !ok {
			return false
		}
		bits.Lsh(bits, 11)
		bits.Or(bits, big.NewInt(int64(i)))
	}
	total := n * 11
	cs := total / 33
	entBits := total - cs
	check := new(big.Int).And(bits, big.NewInt(int64(1<<cs-1)))
	ent := new(big.Int).Rsh(bits, uint(cs)).Bytes()
	entBytes := make([]byte, entBits/8)
	copy(entBytes[len(entBytes)-len(ent):], ent)
	h := sha256.Sum256(entBytes)
	return int64(h[0]>>(8-cs)) == check.Int64()
}

// electrumValid: Electrum 2.x seeds: HMAC-SHA512("Seed version", phrase)
// starts with 01 (standard), 100 (segwit), 101 or 102 (2FA).
func electrumValid(words []string) bool {
	if len(words) < 12 {
		return false
	}
	m := hmac.New(sha512.New, []byte("Seed version"))
	m.Write([]byte(strings.Join(words, " ")))
	x := hex.EncodeToString(m.Sum(nil))
	return strings.HasPrefix(x, "01") || strings.HasPrefix(x, "100") || strings.HasPrefix(x, "101") || strings.HasPrefix(x, "102")
}

// seedPhrases finds runs of 12-24 BIP39 words, separated only by blanks,
// commas or line breaks, that pass the BIP39 or the Electrum check.
func seedPhrases(in Input) []Span {
	v := in.Value
	if len(v) < 12*4 || strings.Count(v, " ")+strings.Count(v, "\n")+strings.Count(v, ",") < 11 {
		return nil
	}
	var out []Span
	var run [][]int // consecutive list words joined by separators
	flush := func() {
		if len(run) >= 12 {
			if sp, ok := bestPhrase(v, run); ok {
				out = append(out, sp)
			}
		}
		run = run[:0]
	}
	for i := 0; i < len(v); {
		if v[i] < 'a' || v[i] > 'z' {
			i++
			continue
		}
		j := i
		for j < len(v) && v[j] >= 'a' && v[j] <= 'z' {
			j++
		}
		if _, ok := bip39Index[v[i:j]]; !ok {
			flush()
		} else {
			if len(run) > 0 && !seedGap(v[run[len(run)-1][1]:i]) {
				flush()
			}
			run = append(run, []int{i, j})
		}
		i = j
	}
	flush()
	return out
}

func seedGap(g string) bool {
	if g == "" || len(g) > 8 {
		return false
	}
	for i := 0; i < len(g); i++ {
		switch g[i] {
		case ' ', '\t', '\n', '\r', ',':
		default:
			return false
		}
	}
	return true
}

func bestPhrase(v string, locs [][]int) (Span, bool) {
	for _, n := range []int{24, 21, 18, 15, 12} {
		for s := 0; s+n <= len(locs); s++ {
			words := make([]string, n)
			for k := 0; k < n; k++ {
				words[k] = v[locs[s+k][0]:locs[s+k][1]]
			}
			// exactly the run, or a run bounded by non-list words
			if bip39Valid(words) || electrumValid(words) {
				st, en := locs[s][0], locs[s+n-1][1]
				return Span{Start: st, End: en, Secret: v[st:en]}, true
			}
		}
	}
	return Span{}, false
}

func bip39Example(entropy []byte) string {
	n := len(entropy) * 8
	cs := n / 32
	h := sha256.Sum256(entropy)
	bits := new(big.Int).SetBytes(entropy)
	bits.Lsh(bits, uint(cs))
	bits.Or(bits, big.NewInt(int64(h[0]>>(8-cs))))
	words := strings.Fields(bip39Text)
	count := (n + cs) / 11
	out := make([]string, count)
	mask := big.NewInt(2047)
	for i := count - 1; i >= 0; i-- {
		out[i] = words[new(big.Int).And(bits, mask).Int64()]
		bits.Rsh(bits, 11)
	}
	return strings.Join(out, " ")
}

// ---- structural formats ----

// elasticServiceToken: base64 of 00 01 00 01 "namespace/service/name:secret"
// (printable, with the colon before the secret).
func elasticServiceToken(s string) bool {
	b, err := decodeAnyB64(s)
	if err != nil || len(b) < 12 || string(b[:4]) != "\x00\x01\x00\x01" {
		return false
	}
	t := string(b[4:])
	for i := 0; i < len(t); i++ {
		if t[i] < 0x21 || t[i] > 0x7e {
			return false
		}
	}
	return strings.Contains(t, ":")
}

// keytab: base64 of a Kerberos keytab (0x05 0x02, then a positive entry size).
func keytab(s string) bool {
	b, err := decodeAnyB64(s)
	if err != nil || len(b) < 40 || b[0] != 5 || b[1] != 2 {
		return false
	}
	n := int32(binary.BigEndian.Uint32(b[2:6]))
	return n > 16 && int(n) <= len(b)
}

// wireguardKey: 32 bytes in base64 (44 chars).
func wireguardKey(in Input) []Span {
	k := strings.ToLower(lastSegment(in.Key))
	if k != "privatekey" && k != "presharedkey" && k != "private_key" && k != "wg_private_key" && k != "wireguard_private_key" {
		return nil
	}
	v := strings.TrimSpace(in.Value)
	if len(v) != 44 || v[43] != '=' {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(b) != 32 || Entropy(v) < 4 {
		return nil
	}
	return []Span{{Start: 0, End: len(in.Value), Secret: in.Value}}
}

// knownTestSecrets: keys and phrases published as development defaults
// (Hardhat/Anvil, Ganache, Truffle, Substrate dev, BIP39 test vectors).
// Funds sent to them are swept at once; finding one is not a leak of a
// private secret.
var knownTestSecrets = map[string]bool{
	"test test test test test test test test test test test junk":                                   true,
	"myth like bonus scare over problem client lizard pioneer submit female collect":                true,
	"candy maple cake sugar pudding cream honey rich smooth crumble sweet treat":                    true,
	"bottom drive obey lake curtain smoke basket hold race lonely fit walk":                         true,
	"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about": true,
	"0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80":                            true,
	"0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d":                            true,
	"0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a":                            true,
	"0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6":                            true,
	"0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a":                            true,
	"0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba":                            true,
	"0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e":                            true,
	"0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356":                            true,
	"0xdbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97":                            true,
	"0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6":                            true,
	"PrivateKey-ewoqjP7PxY4yr3iLTpLisriqt94hdyDFNgchSxGGztUrTXtNN":                                  true,
	"snoPBrXtMeMyMHUVTgbuqAfg1SUTb":                                                                 true,
	"KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn":                                          true,
	"JBSWY3DPEHPK3PXP": true,
}

// KnownTestSecret reports a published development key or phrase.
func KnownTestSecret(v string) bool {
	v = strings.TrimSpace(v)
	if knownTestSecrets[v] || knownTestSecrets["0x"+strings.ToLower(v)] || knownTestSecrets[strings.ToLower(v)] {
		return true
	}
	return knownTestSecrets[strings.Join(strings.Fields(strings.ReplaceAll(v, ",", " ")), " ")]
}

func init() {
	ex32 := []byte(fake(911, 32, aB62))
	exPair := solanaExample(ex32)
	exArr := make([]string, 64)
	for i, b := range exPair {
		exArr[i] = strconv.Itoa(int(b))
	}
	exWIF := b58encodeCheck(append(append([]byte{0x80}, []byte(fake(912, 32, aB62))...), 1), b58Bitcoin)
	xp := make([]byte, 78)
	binary.BigEndian.PutUint32(xp, 0x0488ADE4)
	copy(xp[13:45], fake(913, 32, aB62))
	copy(xp[46:], fake(914, 32, aB62))
	exXprv := b58encodeCheck(xp, b58Bitcoin)
	exXRPL := b58encodeCheck(append([]byte{0x21}, []byte(fake(915, 16, aB62))...), b58Ripple)
	exTezos := b58encodeCheck(append([]byte("\x0d\x0f\x3a\x07"), []byte(fake(916, 32, aB62))...), b58Bitcoin)
	exNsec := bech32Encode("nsec", []byte(fake(917, 32, aB62)))
	exSui := bech32Encode("suiprivkey", append([]byte{0}, []byte(fake(918, 32, aB62))...))
	exCardano := bech32Encode("addr_xsk", []byte(fake(919, 96, aB62)))
	exStellar := stellarExample([]byte(fake(920, 32, aB62)))
	avP := []byte(fake(921, 32, aB62))
	avH := sha256.Sum256(avP)
	exAva := "PrivateKey-" + b58plain(append(avP, avH[28:]...))
	exMnemonic := bip39Example([]byte(fake(922, 16, aB62)))
	exWG := base64.StdEncoding.EncodeToString([]byte(fake(924, 32, aB62)))

	for _, d := range []p3{
		{id: "bip39-seed-phrase", name: "Wallet seed phrase (BIP39 / Electrum, checksum verified)", kind: Secret, sev: Critical,
			match: seedPhrases, ex: exMnemonic, js: `const MNEMONIC = "` + exMnemonic + `";`,
			note: "A recovery phrase gives full control of every account of the wallet; move the funds to a new wallet.",
			src:  "https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki"},
		{id: "bitcoin-wif-private-key", name: "Bitcoin/altcoin WIF private key", kind: Secret, sev: Critical,
			match: runMatch(b58Bitcoin, 51, 52, "5KLc9TQ6", wifKey), ex: exWIF, src: "https://en.bitcoin.it/wiki/Wallet_import_format"},
		{id: "bip32-extended-private-key", lit: "prv", name: "BIP32 extended private key (xprv/yprv/zprv/tprv)", kind: Secret, sev: Critical,
			kw: []string{"prv", "ltpv", "dgpv"}, core: `(?:[xyztuvYZ]prv|Ltpv|dgpv)[1-9A-HJ-NP-Za-km-z]{107}`, sum: bip32Private, ex: exXprv,
			src: "https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki"},
		{id: "bip38-encrypted-key", lit: "6P", name: "BIP38 password-encrypted Bitcoin key", kind: Review, sev: Medium, kw: []string{"6p"},
			core: `6P[1-9A-HJ-NP-Za-km-z]{56}`, sum: bip38Key, ex: b58encodeCheck(append([]byte{0x01, 0x42, 0xc0}, []byte(fake(925, 36, aB62))...), b58Bitcoin),
			note: "Encrypted with a passphrase; weak passphrases fall to brute force.", src: "https://github.com/bitcoin/bips/blob/master/bip-0038.mediawiki"},
		{id: "xrpl-family-seed", name: "XRP Ledger secret seed", kind: Secret, sev: Critical,
			match: runMatch(b58Ripple, 29, 31, "s", xrplSeed), ex: exXRPL, src: "https://xrpl.org/docs/concepts/accounts/cryptographic-keys"},
		{id: "tezos-secret-key", lit: "sk", name: "Tezos secret key", kind: Secret, sev: Critical, kw: []string{"edsk", "spsk", "p2sk"},
			core: `(?:edsk|spsk|p2sk)[1-9A-HJ-NP-Za-km-z]{50,94}`, sum: tezosKey, ex: exTezos, src: "https://tezos.gitlab.io/active/glossary.html"},
		{id: "nostr-nsec", lit: "nsec1", name: "Nostr private key (nsec)", kind: Secret, sev: High, kw: []string{"nsec1"},
			core: `nsec1[02-9ac-hj-np-z]{58}`, sum: bech32Key(func(h string) bool { return h == "nsec" }, 32), ex: exNsec, src: "https://github.com/nostr-protocol/nips/blob/master/19.md"},
		{id: "sui-private-key", lit: "suiprivkey1", name: "Sui private key", kind: Secret, sev: Critical, kw: []string{"suiprivkey1"},
			core: `suiprivkey1[02-9ac-hj-np-z]{59}`, sum: bech32Key(func(h string) bool { return h == "suiprivkey" }, 33), ex: exSui, src: "https://docs.sui.io/concepts/cryptography/transaction-auth/keys-addresses"},
		{id: "cardano-signing-key", lit: "sk1", name: "Cardano bech32 signing key", kind: Secret, sev: Critical, kw: []string{"_sk1", "_xsk1"},
			core: `(?:root|acct|addr|stake|pool|drep|cc_cold|cc_hot|policy|kes|vrf)_x?sk1[02-9ac-hj-np-z]{50,200}`,
			sum:  bech32Key(func(h string) bool { return strings.HasSuffix(h, "_sk") || strings.HasSuffix(h, "_xsk") }, 32, 64, 96, 128), ex: exCardano,
			src: "https://github.com/cardano-foundation/CIPs/tree/master/CIP-0005"},
		{id: "zcash-spending-key", name: "Zcash spending key", kind: Secret, sev: Critical, kw: []string{"secret-extended-key-", "secret-spending-key-"},
			core: `secret-(?:extended-key|spending-key)-(?:main|test|regtest)1[02-9ac-hj-np-z]{60,400}`,
			sum:  bech32Key(func(h string) bool { return strings.HasPrefix(h, "secret-") }), ex: bech32Encode("secret-extended-key-main", []byte(fake(926, 169, aB62))),
			src: "https://zips.z.cash/protocol/protocol.pdf"},
		{id: "stellar-secret-seed", name: "Stellar secret seed", kind: Secret, sev: Critical,
			match: runMatch("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 56, 56, "S", stellarSeed), ex: exStellar, src: "https://developers.stellar.org/docs/encyclopedia/security/signatures-multisig"},
		{id: "avalanche-private-key", lit: "PrivateKey-", name: "Avalanche private key", kind: Secret, sev: Critical, kw: []string{"privatekey-"},
			core: `PrivateKey-[1-9A-HJ-NP-Za-km-z]{48,51}`, sum: avalancheKey, ex: exAva, src: "https://docs.avax.network/"},
		{id: "matrix-recovery-key", name: "Matrix secure backup recovery key", kind: Secret, sev: High,
			core: `Es[1-9A-HJ-NP-Za-km-z]{2}(?: ?[1-9A-HJ-NP-Za-km-z]{4}){11}`, raw: false, sum: matrixRecoveryKey,
			ex: matrixExample([]byte(fake(927, 32, aB62))), src: "https://spec.matrix.org/latest/client-server-api/#key-representation"},
		{id: "ed25519-keypair", name: "Ed25519 secret key (Solana, NEAR, Tendermint)", kind: Secret, sev: Critical,
			match: ed25519Runs,
			ex:    b58plain(exPair), src: "https://docs.solana.com/cli/wallets/file-system"},
		{id: "solana-keypair-array", name: "Solana keypair (JSON byte array)", kind: Secret, sev: Critical,
			match: solanaArray, ex: "[" + strings.Join(exArr, ",") + "]", src: "https://docs.solana.com/cli/wallets/file-system"},
		{id: "aptos-private-key", lit: "-priv-0x", name: "Aptos private key", kind: Secret, sev: Critical, kw: []string{"-priv-0x"},
			core: `(?:ed25519|secp256k1|secp256r1)-priv-0x[0-9a-fA-F]{64}`, check: tokenBody, ex: "ed25519-priv-0x" + hex.EncodeToString([]byte(fake(928, 32, aB62))),
			src: "https://aptos.dev/en/build/sdks/ts-sdk/account"},
		{id: "putty-private-key", lit: "PuTTY-User-Key-File-", name: "PuTTY private key (.ppk)", kind: Secret, sev: Critical, kw: []string{"putty-user-key-file-"},
			core: `PuTTY-User-Key-File-[23]: [a-z0-9@.\-]+`, raw: true, refine: puttyRefine,
			ex: "PuTTY-User-Key-File-3: ssh-ed25519", js: "var k=`PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: x\nPublic-Lines: 2\n`;",
			src: "https://the.earth.li/~sgtatham/putty/0.78/htmldoc/AppendixC.html"},
		{id: "tor-onion-secret-key", lit: "PT0gZWQyNTUxOXYxLXNlY3JldDogdHlwZTAgPT0", name: "Tor v3 onion service secret key", kind: Secret, sev: High, kw: []string{"pt0gzwqyntuxox"},
			core: `PT0gZWQyNTUxOXYxLXNlY3JldDogdHlwZTAgPT0AAA[A-Za-z0-9+/]{86}`, raw: true,
			ex:  "PT0gZWQyNTUxOXYxLXNlY3JldDogdHlwZTAgPT0AAA" + base64.StdEncoding.EncodeToString([]byte(fake(929, 64, aB62)))[:86],
			src: "https://spec.torproject.org/rend-spec/keyblinding-scheme.html"},
		{id: "openvpn-static-key", lit: "-----BEGIN OpenVPN", name: "OpenVPN static / tls-crypt key", kind: Secret, sev: High, kw: []string{"-----begin openvpn"},
			core: `-----BEGIN OpenVPN (?:Static key V1|tls-crypt-v2 (?:client|server) key)-----`, raw: true,
			ex: "-----BEGIN OpenVPN Static key V1-----", src: "https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/"},
		{id: "minisign-secret-key", name: "minisign / signify secret key", kind: Secret, sev: High, kw: []string{"secret key"},
			core: `untrusted comment: [^\r\n]{0,80}secret key\r?\n(?P<secret>RW[A-Za-z0-9+/]{100,300}={0,2})`, raw: true,
			ex:   "untrusted comment: minisign encrypted secret key\nRWRTY0Iy" + base64.StdEncoding.EncodeToString([]byte(fake(930, 150, aB62))),
			want: "RWRTY0Iy" + base64.StdEncoding.EncodeToString([]byte(fake(930, 150, aB62))), src: "https://jedisct1.github.io/minisign/"},
		{id: "kerberos-keytab", lit: "BQIAAA", name: "Kerberos keytab (base64)", kind: Secret, sev: High, kw: []string{"bqiaaa"},
			core: `BQIAAA[A-Za-z0-9+/]{60,}={0,2}`, sum: keytab, ex: base64.StdEncoding.EncodeToString(append([]byte{5, 2, 0, 0, 0, 60}, []byte(fake(931, 60, aB62))...)),
			note: "Keytab keys authenticate as the principal without its password.", src: "https://web.mit.edu/kerberos/krb5-1.12/doc/formats/keytab_file_format.html"},
		{id: "java-keystore-blob", name: "Java keystore / PKCS#12 bundle (base64)", kind: Review, sev: Medium, kw: []string{"/u3+7q", "zs7ozg", "ibazcc"},
			core: `(?:/u3\+7QAAAA[EI]|zs7OzgAAAA[EI])[A-Za-z0-9+/]{100,}={0,2}|MI[I-L][A-Za-z0-9+/]{2}[AQgw]IBAzCC[A-Za-z0-9+/]{100,}={0,2}`, raw: true,
			ex: "/u3+7QAAAAI" + base64.StdEncoding.EncodeToString([]byte(fake(932, 90, aB62))), note: "Private keys inside are protected by the keystore password; look for it nearby.",
			src: "https://docs.oracle.com/en/java/javase/21/security/java-cryptography-architecture-jca-reference-guide.html"},
		{id: "git-crypt-key", lit: "AEdJVENSWVBUS0VZ", name: "git-crypt symmetric key (base64)", kind: Secret, sev: High, kw: []string{"aedjvenswvbus0vz"},
			core: `AEdJVENSWVBUS0VZ[A-Za-z0-9+/]{60,}={0,2}`, raw: true, ex: "AEdJVENSWVBUS0VZ" + base64.StdEncoding.EncodeToString([]byte(fake(933, 90, aB62))),
			note: "Decrypts every git-crypt protected file of the repository.", src: "https://github.com/AGWA/git-crypt"},
		{id: "dnssec-private-key", lit: "Private-key-format:", name: "DNSSEC / BIND private key", kind: Secret, sev: High, kw: []string{"private-key-format:"},
			core: `Private-key-format: v1\.[0-3]\r?\nAlgorithm: \d+[^\r\n]*\r?\n(?:Modulus|PrivateKey): (?P<secret>[A-Za-z0-9+/]{20,}={0,2})`, raw: true,
			ex:   "Private-key-format: v1.3\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: " + base64.StdEncoding.EncodeToString([]byte(fake(934, 32, aB62))),
			want: base64.StdEncoding.EncodeToString([]byte(fake(934, 32, aB62))), src: "https://bind9.readthedocs.io/en/latest/reference.html"},
		{id: "tsig-key", name: "DNS TSIG key", kind: Secret, sev: High, kw: []string{"hmac-"},
			core: `key\s+"?[\w.\-]+"?\s*\{[^}]*?algorithm\s+"?hmac-(?:md5|sha1|sha224|sha256|sha384|sha512)[^}]*?secret\s+"(?P<secret>[A-Za-z0-9+/]{16,}={0,2})"`, raw: true,
			ex:   `key "xfer" { algorithm hmac-sha256; secret "` + base64.StdEncoding.EncodeToString([]byte(fake(935, 32, aB62))) + `"; };`,
			want: base64.StdEncoding.EncodeToString([]byte(fake(935, 32, aB62))), src: "https://bind9.readthedocs.io/en/latest/chapter7.html#tsig"},
		{id: "totp-secret-uri", name: "TOTP/HOTP secret in an otpauth URI", kind: Secret, sev: High, kw: []string{"otpauth://"},
			core: `(?i)otpauth://[th]otp/[^\s"'<>]*?[?&]secret=(?P<secret>[A-Z2-7]{16,128})`, raw: true,
			ex: "otpauth://totp/acme:alice?secret=" + strings.ToUpper(fake(936, 32, aB32L)) + "&issuer=acme", want: strings.ToUpper(fake(936, 32, aB32L)),
			note: "Anyone with this secret can generate the account's one-time codes.", src: "https://github.com/google/google-authenticator/wiki/Key-Uri-Format"},
		{id: "otpauth-migration-uri", name: "Google Authenticator export (otpauth-migration)", kind: Secret, sev: High, kw: []string{"otpauth-migration://"},
			core: `otpauth-migration://offline\?data=(?P<secret>[A-Za-z0-9%+/=_\-]{20,})`, raw: true,
			ex: "otpauth-migration://offline?data=" + base64.StdEncoding.EncodeToString([]byte(fake(937, 40, aB62))), want: base64.StdEncoding.EncodeToString([]byte(fake(937, 40, aB62))),
			src: "https://github.com/google/google-authenticator-android"},
		{id: "lnd-macaroon", name: "Lightning (LND) macaroon", kind: Secret, sev: High, kw: []string{"0201036c6e64", "agedbg5k"},
			core: `0201036c6e64[0-9a-fA-F]{60,1000}|AgEDbG5k[A-Za-z0-9+/_\-]{40,700}={0,2}`, raw: true,
			ex: "0201036c6e64" + hex.EncodeToString([]byte(fake(938, 60, aB62))), note: "An admin macaroon can spend the node's funds.", src: "https://docs.lightning.engineering/lightning-network-tools/lnd/macaroons"},
		{id: "substrate-secret-seed", name: "Substrate/Polkadot secret seed", kind: Secret, sev: Critical, kw: []string{"secret seed"},
			core: `(?i)secret\s+seed\s*:\s*(?P<secret>0x[0-9a-f]{64})`, raw: true, check: tokenBody,
			ex: "Secret seed:       0x" + hex.EncodeToString([]byte(fake(939, 32, aB62))), want: "0x" + hex.EncodeToString([]byte(fake(939, 32, aB62))),
			src: "https://docs.substrate.io/reference/command-line-tools/subkey/"},
		{id: "monero-secret-key", name: "Monero secret spend/view key", kind: Secret, sev: Critical, kw: []string{"secret spend key", "secret view key"},
			core: `(?i)secret\s+(?:spend|view)\s+key\s*[:=]?\s*(?P<secret>[0-9a-f]{64})`, raw: true, check: tokenBody,
			ex: "Secret spend key: " + hex.EncodeToString([]byte(fake(940, 32, aB62))), want: hex.EncodeToString([]byte(fake(940, 32, aB62))),
			src: "https://www.getmonero.org/resources/moneropedia/spendkey.html"},
		{id: "ed25519-pkcs8-key", name: "Ed25519/X25519 private key (PKCS#8 DER, no PEM markers)", kind: Secret, sev: Critical, kw: []string{"mc4caqawbqydk2v", "302e020100300506032b65"},
			core: `MC4CAQAwBQYDK2V[wu]BCIEI[A-Za-z0-9+/]{43}=?|302e020100300506032b65(?:70|6e)04220420[0-9a-fA-F]{64}`, raw: true,
			ex: "MC4CAQAwBQYDK2VwBCIEI" + base64.StdEncoding.EncodeToString([]byte(fake(941, 32, aB62)))[:43], src: "https://datatracker.ietf.org/doc/html/rfc8410"},
		{id: "apple-p8-key-body", lit: "MIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQg", name: "EC P-256 private key body (Apple .p8, no PEM markers)", kind: Secret, sev: Critical, kw: []string{"migtageambmgbyqgsm49ageg"},
			core: `MIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQg[A-Za-z0-9+/]{100,180}={0,2}`, raw: true,
			ex:  "MIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQg" + base64.StdEncoding.EncodeToString([]byte(fake(942, 100, aB62))),
			src: "https://developer.apple.com/documentation/appstoreconnectapi/creating-api-keys-for-app-store-connect-api"},
		{id: "vault-unseal-key", name: "HashiCorp Vault unseal key", kind: Secret, sev: Critical, kw: []string{"unseal key"},
			core: `(?i)unseal key \d+:\s*(?P<secret>[A-Za-z0-9+/]{43,44}=?|[0-9a-f]{64,66})`, raw: true,
			ex: "Unseal Key 1: " + base64.StdEncoding.EncodeToString([]byte(fake(943, 33, aB62))), want: base64.StdEncoding.EncodeToString([]byte(fake(943, 33, aB62))),
			src: "https://developer.hashicorp.com/vault/docs/concepts/seal"},
		{id: "keepass-key-file", lit: "<KeyFile>", name: "KeePass key file", kind: Secret, sev: High, kw: []string{"<keyfile>"},
			core: `<KeyFile>\s*<Meta>\s*<Version>[12]\.0</Version>\s*</Meta>\s*<(?:Key>\s*<)?Data(?: Hash="[0-9A-Fa-f]{8}")?>\s*(?P<secret>[0-9A-Za-z+/= \t\r\n]{32,100})</Data>`, raw: true,
			ex:   "<KeyFile>\n<Meta>\n<Version>2.0</Version>\n</Meta>\n<Key>\n<Data Hash=\"973F09BE\">" + strings.ToUpper(hex.EncodeToString([]byte(fake(944, 32, aB62)))) + "</Data>",
			want: strings.ToUpper(hex.EncodeToString([]byte(fake(944, 32, aB62)))), js: "var k=`<KeyFile>\n<Meta>\n<Version>2.0</Version>\n</Meta>\n<Key>\n<Data Hash=\"973F09BE\">" + strings.ToUpper(hex.EncodeToString([]byte(fake(944, 32, aB62)))) + "</Data>`;",
			note: "With the database file, this key file opens the KeePass vault (alone, or with its master password).", src: "https://keepass.info/help/base/keys.html"},
		{id: "ethereum-keystore", name: "Ethereum keystore (encrypted wallet JSON)", kind: Review, sev: Medium, kw: []string{"ciphertext"},
			core: `"(?:crypto|Crypto)"\s*:\s*\{[^{}]{0,300}?"ciphertext"\s*:\s*"(?P<secret>[0-9a-f]{64,})"`, raw: true,
			ex: `{"crypto":{"cipher":"aes-128-ctr","ciphertext":"` + hex.EncodeToString([]byte(fake(945, 32, aB62))) + `","kdf":"scrypt"}}`, want: hex.EncodeToString([]byte(fake(945, 32, aB62))),
			js:   "var w=`{\"crypto\":{\"cipher\":\"aes-128-ctr\",\"ciphertext\":\"" + hex.EncodeToString([]byte(fake(945, 32, aB62))) + "\",\"kdf\":\"scrypt\"}}`;",
			note: "Encrypted with the wallet password; weak passwords fall to brute force.", src: "https://ethereum.org/en/developers/docs/data-structures-and-encoding/web3-secret-storage/"},
		{id: "age-plugin-identity", lit: "AGE-PLUGIN-", name: "age plugin identity", kind: Secret, sev: High, kw: []string{"age-plugin-"},
			core: `AGE-PLUGIN-[A-Z0-9_]+-1[02-9AC-HJ-NP-Z]{20,}`, sum: bech32Key(func(h string) bool { return strings.HasPrefix(h, "age-plugin-") }),
			ex: strings.ToUpper(bech32Encode("age-plugin-yubikey-", []byte(fake(946, 20, aB62)))), src: "https://github.com/str4d/age-plugin-yubikey"},
		{id: "elastic-service-token", name: "Elasticsearch service account token", kind: Secret, sev: Critical, kw: []string{"aaeaaw"}, lit: "AAEAAW",
			core: `AAEAAW[A-Za-z0-9+/_\-]{30,200}={0,2}`, sum: elasticServiceToken,
			ex:  base64.StdEncoding.EncodeToString(append([]byte{0, 1, 0, 1}, []byte("elastic/fleet-server/token1:"+fake(947, 22, aB62))...)),
			src: "https://www.elastic.co/guide/en/elasticsearch/reference/current/service-accounts.html"},
		{id: "wireguard-private-key", name: "WireGuard private / preshared key", kind: Secret, sev: High,
			match: wireguardKey, ex: exWG, js: `var PrivateKey = "` + exWG + `";`, src: "https://www.wireguard.com/quickstart/"},
	} {
		Register(d.build())
	}
}

// runMatch finds maximal runs of an alphabet with a length in [min, max]
// that start with one of first and pass check. A byte scan instead of a
// regexp: these formats have no literal prefix to search for, and they
// run on every string.
func runMatch(alpha string, min, max int, first string, check func(string) bool) func(Input) []Span {
	var in [256]bool
	for i := 0; i < len(alpha); i++ {
		in[alpha[i]] = true
	}
	return func(inp Input) []Span {
		var out []Span
		forRuns(inp.Value, &in, min, max, func(i, j int) {
			v := inp.Value[i:j]
			if strings.IndexByte(first, v[0]) >= 0 && check(v) {
				out = append(out, Span{Start: i, End: j, Secret: v})
			}
		})
		return out
	}
}

// forRuns calls f for each run of table characters of length [min, max]
// that is not part of a longer word (letters, digits, _ and - around it).
func forRuns(v string, table *[256]bool, min, max int, f func(i, j int)) {
	if len(v) < min {
		return // most strings are far shorter than a key run
	}
	for i := 0; i < len(v); {
		if !table[v[i]] {
			i++
			continue
		}
		j := i
		for j < len(v) && table[v[j]] {
			j++
		}
		if n := j - i; n >= min && n <= max && !wordByte(v, i-1) && !wordByte(v, j) {
			f(i, j)
		}
		i = j
	}
}

func wordByte(v string, i int) bool {
	if i < 0 || i >= len(v) {
		return false
	}
	c := v[i]
	return c == '_' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

var b58Table, b64Table, hexTable [256]bool

func init() {
	for i := 0; i < len(b58Bitcoin); i++ {
		b58Table[b58Bitcoin[i]] = true
	}
	for _, c := range aB62 + "+/=" {
		b64Table[c] = true
	}
	for _, c := range "0123456789abcdefABCDEF" {
		hexTable[c] = true
	}
}

// ed25519Runs: base58 (86-88), base64 (88 with ==) or hex (128) strings of
// a 64-byte Ed25519 keypair.
func ed25519Runs(in Input) []Span {
	var out []Span
	v := in.Value
	if len(v) < 86 {
		return nil // every form below is 86 bytes or more
	}
	add := func(i, j int) {
		if ed25519Encoded(v[i:j]) {
			out = append(out, Span{Start: i, End: j, Secret: v[i:j]})
		}
	}
	forRuns(v, &b58Table, 86, 88, add)
	forRuns(v, &b64Table, 88, 88, func(i, j int) {
		if strings.HasSuffix(v[i:j], "==") {
			add(i, j)
		}
	})
	forRuns(v, &hexTable, 128, 128, add)
	// 0x + 128 hex: the x is a word byte, so look for it directly
	for k := strings.Index(v, "0x"); k >= 0 && k+130 <= len(v); {
		if !wordByte(v, k-1) && !wordByte(v, k+130) {
			ok := true
			for _, c := range []byte(v[k+2 : k+130]) {
				ok = ok && hexTable[c]
			}
			if ok {
				add(k, k+130)
			}
		}
		n := strings.Index(v[k+2:], "0x")
		if n < 0 {
			break
		}
		k += 2 + n
	}
	return out
}

func b58plain(b []byte) string {
	n := new(big.Int).SetBytes(b)
	var out []byte
	m := new(big.Int)
	base := big.NewInt(58)
	for n.Sign() > 0 {
		n.DivMod(n, base, m)
		out = append(out, b58Bitcoin[m.Int64()])
	}
	for _, x := range b {
		if x != 0 {
			break
		}
		out = append(out, '1')
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

func matrixExample(key []byte) string {
	b := append([]byte{0x8b, 0x01}, key[:32]...)
	var x byte
	for _, c := range b {
		x ^= c
	}
	s := b58plain(append(b, x))
	var parts []string
	for i := 0; i < len(s); i += 4 {
		e := i + 4
		if e > len(s) {
			e = len(s)
		}
		parts = append(parts, s[i:e])
	}
	return strings.Join(parts, " ")
}

func puttyRefine(in Input, _ Span) (Kind, Severity, string) {
	if strings.Contains(in.Value, "Encryption: none") {
		return Secret, Critical, "Unencrypted PuTTY private key: usable as is for SSH logins."
	}
	return Review, Medium, "Passphrase-protected PuTTY key; weak passphrases fall to brute force."
}
