package detect

import (
	"strings"
	"testing"
)

// Gated runs of the providers_payments_fraud detectors on hits, near misses and keys whose
// names only contain a provider word inside another identifier.
func TestGapE1(t *testing.T) {
	b62 := func(seed uint32, n int) string { return fake(seed, n, aB62) }
	hx := func(seed uint32, n int) string { return fake(seed, n, aHex) }
	hmsMgmt := makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"access_key":"`+hx(11600, 24)+`","type":"management","version":2,"iat":1730000000,"exp":1730604800,"jti":"`+uuidOf(11601)+`"}`)
	hmsApp := makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"access_key":"`+hx(11602, 24)+`","type":"app","version":2,"room_id":"r1","iat":1730000000}`)
	cases := []struct {
		id, key, value, want string
	}{
		{"tabby-secret-key", "TABBY_SECRET_KEY", "sk_test_" + uuidOf(11603), "sk_test_" + uuidOf(11603)},
		{"tabby-secret-key", "STRIPE_SECRET_KEY", "sk_test_" + b62(11604, 24), ""},
		{"tabby-secret-key", "TABBY_SECRET_KEY", b62(11605, 32), ""},
		{"portone-api-secret", "PORTONE_API_SECRET", b62(11606, 80), b62(11606, 80)},
		{"portone-api-secret", "reportOneSecret", b62(11607, 80), ""},
		{"seon-license-key", "SEON_LICENSE_KEY", uuidOf(11608), uuidOf(11608)},
		{"seon-license-key", "closeOnClickApiKey", uuidOf(11609), ""},
		{"alloy-api-secret", "ALLOY_WORKFLOW_SECRET", b62(11610, 32), b62(11610, 32)},
		{"alloy-api-secret", "ALLOYDB_SECRET", b62(11611, 32), ""},
		{"forminit-api-token", "FORMINIT_API_KEY", "fi_" + b62(11612, 32), "fi_" + b62(11612, 32)},
		{"forminit-api-token", "formInitialToken", b62(11613, 32), ""},
		{"forminit-api-token", "getFormToken", b62(11614, 32), ""},
		{"getui-master-secret", "GETUI_MASTER_SECRET", b62(11615, 22), b62(11615, 22)},
		{"getui-master-secret", "getUidSecret", b62(11616, 22), ""},
		{"stamped-private-key", "STAMPED_IO_PRIVATE_KEY", b62(11617, 32), b62(11617, 32)},
		{"stamped-private-key", "timestampedPrivateKey", b62(11618, 32), ""},
		{"attentive-api-key", "ATTENTIVE_API_KEY", b62(11619, 40), b62(11619, 40)},
		{"attentive-api-key", "inattentiveToken", b62(11620, 40), ""},
		{"postscript-api-key", "POSTSCRIPT_API_KEY", "sk_" + b62(11621, 32), "sk_" + b62(11621, 32)},
		{"postscript-api-key", "postscriptFontKey", "sk_" + b62(11622, 32), ""},
		{"pika-api-key", "PIKA_API_KEY", b62(11623, 40), b62(11623, 40)},
		{"pika-api-key", "pikachuToken", b62(11624, 40), ""},
		{"smile-io-api-key", "SMILE_IO_API_KEY", "api_" + b62(11625, 16), "api_" + b62(11625, 16)},
		{"smile-io-api-key", "SMILE_IO_API_KEY", b62(11626, 32), ""},
		{"kochava-api-key", "KOCHAVA_API_KEY", strings.ToUpper(uuidOf(11627)), strings.ToUpper(uuidOf(11627))},
		{"umeng-master-secret", "UMENG_MASTER_SECRET", hx(11628, 32), hx(11628, 32)},
		{"umeng-master-secret", "UMENG_APPKEY", hx(11629, 32), ""},
		{"stepfun-api-key", "STEPFUN_API_KEY", b62(11632, 64), b62(11632, 64)},
		{"stepfun-api-key", "stepFunctionsApiKey", b62(11633, 64), ""},
		{"ksyun-secret-access-key", "webhooks_secret", b62(11634, 40), ""},
		{"100ms-management-token", "", hmsMgmt, hmsMgmt},
		{"100ms-management-token", "", hmsApp, ""},
		{"arkose-private-key", "ARKOSE_PRIVATE_KEY", uuidOf(11630), uuidOf(11630)},
		{"arkose-private-key", "ARKOSE_PUBLIC_KEY", uuidOf(11631), ""},
	}
	for _, c := range cases {
		d := ByID(c.id)
		if d == nil {
			t.Fatalf("%s: not registered", c.id)
		}
		in := &Input{Value: c.value, Key: c.key}
		var got []string
		for _, sp := range d.RunGated(in) {
			if sp.Dropped != "" {
				continue // listed with a reason, not reported as this format
			}
			got = append(got, sp.Secret)
		}
		if c.want == "" && len(got) > 0 {
			t.Errorf("%s: %s=%q matched %v", c.id, c.key, c.value, got)
		}
		if c.want != "" && strings.Join(got, ",") != c.want {
			t.Errorf("%s: %s=%q got %v, want %q", c.id, c.key, c.value, got, c.want)
		}
	}
}
