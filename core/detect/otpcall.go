package detect

import (
	"encoding/base32"
	"strings"
)

// otp-secret-call: the shared secret handed to a TOTP/HOTP library. The
// value is base32 and nothing in it says what it is; the call does. A
// seed that leaks lets anyone generate the second factor it protects.

func init() {
	ex := strings.ToUpper(fake(951, 32, aB32L))
	Register(&Detector{
		ID: "otp-secret-call", Name: "TOTP/HOTP shared secret passed to an OTP library", Kind: Secret, Severity: High,
		Match:  otpSecretCall,
		Redact: [2]int{2, 2},
		CheckNote: "Anyone holding this seed generates the account's one-time codes, so the second factor it guards is gone. " +
			"Rotate it by re-enrolling the authenticator.",
		Source: "https://datatracker.ietf.org/doc/html/rfc6238",
		Examples: []Example{
			{`otp = ROTP::TOTP.new("` + ex + `", issuer: "Acme")`, ex},
			{`totp = pyotp.TOTP("` + ex[:16] + `")`, ex[:16]},
			{`code, _ := totp.GenerateCode("` + ex + `", time.Now())`, ex},
			{`authenticator.check(token, "` + ex + `")`, ex},
		},
		NotMatch: []string{`otp = ROTP::TOTP.new("AAAAAAAAAAAAAAAA")`, `totp = pyotp.TOTP(pyotp.random_base32())`, `otp = ROTP::TOTP.new("JBSWY3DPEHPK3PXP")`},
	})
}

// otpCalls maps an OTP call (its last one or two name segments) to the
// argument that holds the secret.
var otpCalls = map[string]int{
	"TOTP.new": 1, "HOTP.new": 1, // Ruby rotp: ROTP::TOTP.new(secret)
	"pyotp.TOTP": 1, "pyotp.HOTP": 1, "totp.TOTP": 1, "hotp.HOTP": 1, // Python pyotp
	"totp.GenerateCode": 1, "hotp.GenerateCode": 1, "totp.Validate": 2, "hotp.Validate": 2, // Go pquerna/otp
	"authenticator.generate": 1, "authenticator.check": 2, "authenticator.verify": 2, // JS otplib
	"totp.generate": 1, "totp.check": 2, "totp.verify": 2, "hotp.generate": 1,
	"GoogleAuthenticator.getCode": 2, "verifyCode": 2, // PHP sonata/PHPGangsta
}

func otpSecretCall(in Input) []Span {
	if in.Raw || in.Arg == 0 || in.Call == "" {
		return nil
	}
	call := strings.ReplaceAll(strings.TrimPrefix(in.Call, "new "), "::", ".")
	parts := strings.Split(call, ".")
	want := 0
	for n := 2; n >= 1 && want == 0; n-- {
		if len(parts) >= n {
			want = otpCalls[strings.Join(parts[len(parts)-n:], ".")]
		}
	}
	if want == 0 || in.Arg != want || !otpSeed(in.Value) {
		return nil
	}
	return []Span{{Start: 0, End: len(in.Value), Secret: in.Value}}
}

// rfc4226Example: the seed of the RFC test vectors and of most tutorials
// ("12345678901234567890" in base32, and "Hello!\xde\xad\xbe\xef").
var otpDocSeeds = map[string]bool{"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ": true, "JBSWY3DPEHPK3PXP": true}

// otpSeed: 16+ base32 characters (an 80-bit seed or more) that decode,
// with enough distinct symbols not to be a filler or a counting run.
func otpSeed(v string) bool {
	s := strings.ToUpper(strings.TrimRight(strings.ReplaceAll(v, " ", ""), "="))
	if len(s) < 16 || len(s) > 128 || otpDocSeeds[s] {
		return false
	}
	distinct := map[byte]bool{}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= '2' && c <= '7') {
			return false
		}
		distinct[c] = true
	}
	if len(distinct) < 8 {
		return false
	}
	_, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s[:len(s)/8*8])
	return err == nil
}
