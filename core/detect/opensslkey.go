package detect

import (
	"encoding/hex"
	"regexp"
	"strings"
)

// An OpenSSL command line carries its key in the open: the raw key of
// `openssl enc -K <hex>`, and the hexkey: parameter that kdf, mac, pkeyutl
// and the signing commands take through -kdfopt, -macopt, -pkeyopt and
// -sigopt. Scripts, Makefiles and test drivers write it down as a hex
// string; the option names it as key material, so no other name is needed.
// OpenSSL's own test-vector files (evpkdf.txt, evpmac.txt) write the same
// parameters as `Ctrl.IKM = hexkey:...`, `Ctrl.Secret = hexsecret:...`,
// `Ctrl.hexpass = hexpass:...`. A hexsalt:, hexinfo: or the TLS PRF's
// hexseed: client random is not secret and is left alone.
var (
	opensslHexKey  = regexp.MustCompile(`(?:^|[\s"'{(=])-(?:kdfopt|macopt|pkeyopt|sigopt|skeyopt)\s+(hexkey|hexsecret|hexpass|hexseed):([0-9a-fA-F]{8,512})\b`)
	opensslCtrlKey = regexp.MustCompile(`\bCtrl\.\w+\s*=\s*(hexkey|hexsecret|hexpass):([0-9a-fA-F]{8,512})\b`)
	opensslEncK    = regexp.MustCompile(`\bopenssl\b[^\n]{0,240}?\s-K\s+([0-9a-fA-F]{16,128})\b`)
)

func opensslKeys(in Input) []Span {
	var out []Span
	add := func(re *regexp.Regexp) {
		for _, m := range re.FindAllStringSubmatchIndex(in.Value, -1) {
			g := len(m) - 2 // the value is the last group
			v := in.Value[m[g]:m[g+1]]
			if strings.Count(v, v[:1]) == len(v) {
				continue // 00000000: a placeholder, not a key
			}
			// hexpass: is a passphrase written as hex, so text is expected there
			pass := len(m) > 4 && in.Value[m[2]:m[3]] == "hexpass"
			if b, err := hex.DecodeString(v[:len(v)&^1]); err == nil && (countingBytes(b) || !pass && textBytes(b)) {
				continue // 000102...: a test pattern; 2d2d2d2d2d4245...: text written as hex
			}
			out = append(out, Span{Start: m[g], End: m[g+1], Secret: v})
		}
	}
	if strings.Contains(in.Value, "hex") {
		add(opensslHexKey)
		if strings.Contains(in.Value, "Ctrl.") {
			add(opensslCtrlKey)
		}
	}
	if strings.Contains(in.Value, "-K") {
		add(opensslEncK)
	}
	return out
}

func init() {
	Register(&Detector{
		ID: "openssl-command-key", Name: "Key on an OpenSSL command line", Kind: Secret, Severity: Medium,
		Keywords:  []string{"hexkey:", "hexsecret:", "hexpass:", "hexseed:", "openssl"},
		Match:     opensslKeys,
		Redact:    [2]int{4, 2},
		CheckNote: "The raw key of openssl enc -K, or the hexkey: parameter of kdf, mac, pkeyutl and signing commands. A symmetric key has no provider to ask.",
		Source:    "https://docs.openssl.org/master/man1/openssl-kdf/",
		Examples: []Example{
			{`const cmd = "openssl kdf -keylen 16 -mac HMAC -digest SHA256 -kdfopt hexkey:9f8e7d6c5b4a39281706f5e4d3c2b1a0 -kdfopt hexinfo:0a0b";`, `9f8e7d6c5b4a39281706f5e4d3c2b1a0`},
			{`Ctrl.IKM = hexkey:6a3f0c91d2b74e58a1c96f03b8e2d47a`, `6a3f0c91d2b74e58a1c96f03b8e2d47a`},
			{`Ctrl.hexpass = hexpass:73336372337450617373`, `73336372337450617373`},
			{`const enc = "openssl enc -aes-128-cbc -K 4f1e8a2b9c3d7e6f0a5b8c1d2e3f4a5b -iv 00000000000000000000000000000000 -in a";`, `4f1e8a2b9c3d7e6f0a5b8c1d2e3f4a5b`},
		},
		NotMatch: []string{
			`const cmd = "openssl kdf -kdfopt hexkey:$KEY -kdfopt hexinfo:$INFO";`,
			`const enc = "openssl enc -aes-128-cbc -K 00000000000000000000000000000000";`,
			`Ctrl.hexsalt = hexsalt:6a3f0c91d2b74e58a1c96f03b8e2d47a`,
			`Ctrl.client_random = hexseed:6a3f0c91d2b74e58a1c96f03b8e2d47a`,
		},
	})
}

// countingBytes: each byte one more than the one before (00 01 02 ...),
// the pattern test vectors fill a key with.
func countingBytes(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	for i := 1; i < len(b); i++ {
		if b[i] != b[i-1]+1 {
			return false
		}
	}
	return true
}

// textBytes: every byte printable ASCII, so the hex spells out text (a
// PEM header, a passphrase) rather than holding random key bytes.
func textBytes(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}
