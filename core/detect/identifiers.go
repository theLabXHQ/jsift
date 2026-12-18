package detect

import (
	"regexp"
	"strings"
)

// Account identifiers: values that name a role, a user, a policy or an
// application rather than granting access. They are not secrets, but a
// repository that ships one tells an attacker how the account is built,
// and other secret scanners report them too, so
// they are findings with a kind that says what they are.

const aB32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// awsUniqueIDPrefixes: the AWS unique-ID prefixes that are not access
// keys. AKIA/ASIA/ABIA/ACCA are handled by aws-access-key-id; these name
// an IAM entity and are 21 characters, one more than an access key ID.
var awsUniqueID = map[string]string{
	"AIDA": "IAM user",
	"AROA": "IAM role",
	"AGPA": "IAM group",
	"ANPA": "managed policy",
	"ANVA": "managed policy version",
	"AIPA": "EC2 instance profile",
	"APKA": "public key (CodeCommit/EC2)",
	"ASCA": "server certificate",
}

var awsUniqueIDRe = boundary(`(?:AIDA|AROA|AGPA|ANPA|ANVA|AIPA|APKA|ASCA)[A-Z0-9]{17}`)

func awsUniqueIDMatch(in Input) []Span {
	out := regexSpans(awsUniqueIDRe, in.Value)
	for i := range out {
		v := out[i].Secret
		out[i].Extra = map[string]string{"entity": awsUniqueID[v[:4]]}
		// the body is base32: a value holding 0, 1, 8 or 9 is not a real
		// identifier, and is listed with that reason rather than dropped
		if bad := awsNotBase32(v[4:]); bad != "" {
			out[i].Dropped = "AWS unique IDs are base32 (A-Z, 2-7); this one holds " + bad
		}
	}
	return out
}

var exAWSRole = "AROA" + fake(911, 17, aB32)

// wechatAppIDRe: a WeChat Official Account / Mini Program AppID: "wx"
// and 16 hex digits. It ships in client code by design and names the
// application the AppSecret belongs to.
var wechatAppIDRe = boundary(`wx[0-9a-f]{16}`)

func init() {
	Register(
		&Detector{
			ID: "aws-unique-id", Name: "AWS IAM unique ID (role, user, policy)", Kind: Review, Severity: Low,
			Keywords: []string{"AIDA", "AROA", "AGPA", "ANPA", "ANVA", "AIPA", "APKA", "ASCA"},
			Match:    awsUniqueIDMatch,
			Redact:   [2]int{8, 4},
			CheckNote: "Not a credential: it names an IAM entity in the account. It maps the account's roles and policies for an attacker, " +
				"and it works as a principal in a trust policy and in the aws:userid condition key.",
			Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-unique-ids",
			Examples: []Example{
				{`var r={RoleId:"` + exAWSRole + `"}`, exAWSRole},
			},
			NotMatch: []string{"AROA1234", "XAROAJOUCTXAAZUDZWUZ3X"},
		},
		&Detector{
			ID: "wechat-app-id", Name: "WeChat AppID (Official Account / Mini Program)", Kind: PublicByDesign, Severity: Low,
			Keywords:  []string{"wx"},
			Pattern:   Compiled(wechatAppIDRe),
			Redact:    [2]int{6, 4},
			CheckNote: "Shipped in the client by design. It names the application whose AppSecret grants access; look for that secret next to it.",
			Source:    "https://developers.weixin.qq.com/doc/oplatform/Mobile_App/WeChat_Login/Development_Guide.html",
			Examples:  []Example{{`var conf={appid:"wx` + fake(912, 16, aHex) + `"}`, "wx" + fake(912, 16, aHex)}},
			NotMatch:  []string{"wx12", "wxZZZZZZZZZZZZZZZZ"},
		},
	)
}

// ---- JWK private key members ----

// jwkMember: the private members of a JSON Web Key. "d" is the private
// exponent (RSA) or the private scalar (EC/OKP), "k" the whole key of an
// oct (symmetric) key, and p/q/dp/dq/qi the RSA primes and precomputed
// values. A JWK that carries any of them is a private key, however the
// file calls it, so the member name is the whole context needed.
var jwkMemberNames = map[string]bool{"d": true, "k": true, "p": true, "q": true, "dp": true, "dq": true, "qi": true}

var jwkValueRe = regexp.MustCompile(`^[A-Za-z0-9_\-]{16,1000}$`)

func jwkPrivateMember(in Input) []Span {
	if in.Raw {
		return nil
	}
	name := lastSegment(in.Key)
	if !jwkMemberNames[name] {
		return nil
	}
	v := strings.TrimSpace(in.Value)
	if !jwkValueRe.MatchString(v) {
		return nil
	}
	// a JWK is an object: kty says which key type, and the private
	// members only mean a key inside one. The path or a sibling carries
	// it; without it, "p" and "q" are too common to read as a key.
	if !jwkContext(in) {
		return nil
	}
	return []Span{{Start: 0, End: len(in.Value), Secret: in.Value}}
}

// jwkContext: the value sits in a JWK. Either the path names the key set
// (keys, jwk, jwks, privateKey), or a sibling string is a key type or
// a JWK algorithm name.
func jwkContext(in Input) bool {
	ctx := strings.ToLower(in.Path + " " + in.Call)
	for _, w := range []string{"jwk", "jwks", "keys", "privatekey", "private_key", "webkey"} {
		if strings.Contains(ctx, w) {
			return true
		}
	}
	for _, s := range in.Siblings {
		switch s {
		case "RSA", "EC", "OKP", "oct", "Ed25519", "Ed448", "X25519", "P-256", "P-384", "P-521", "secp256k1":
			return true
		}
	}
	return false
}

var exJWKd = fake(913, 43, aB64U)

func init() {
	Register(&Detector{
		ID: "jwk-private-member", Name: "JWK private key member (named member)", Kind: Secret, Severity: Critical,
		Match:     jwkPrivateMember,
		Redact:    [2]int{4, 4},
		CheckNote: "A JSON Web Key that carries d, k or an RSA prime is the private key, not the public one: it signs tokens and decrypts data.",
		Source:    "https://www.rfc-editor.org/rfc/rfc7518#section-6",
		// a key whose object is parsed is reported by jwk-private-key,
		// which has the whole object to go on; this one reads the member
		// where only its name and the path around it are known
		Examples: []Example{
			{`var c={"privateKey":{"d":"` + exJWKd + `"}}`, exJWKd},
		},
		NotMatch: []string{`var o={d:"` + exJWKd + `"}`},
	})
}
