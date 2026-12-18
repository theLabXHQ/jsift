package detect

import (
	"strings"
	"testing"
)

// Gated runs of the providers_payments_regional detectors on hits and near misses.
func TestGapC4(t *testing.T) {
	b62 := func(seed uint32, n int) string { return fake(seed, n, aB62) }
	cases := []struct {
		id, key, value, want string
	}{
		{"wompi-private-key", "", "prv_test_" + b62(10100, 32), "prv_test_" + b62(10100, 32)},
		{"wompi-private-key", "", "pub_prod_" + b62(10101, 32), ""},
		{"wompi-events-secret", "", "test_events_" + b62(10102, 32), "test_events_" + b62(10102, 32)},
		{"wompi-integrity-secret", "", "x=test_integrity_" + b62(10103, 32), "test_integrity_" + b62(10103, 32)},
		{"omise-secret-key", "", "skey_test_" + fake(10104, 19, aLow), "skey_test_" + fake(10104, 19, aLow)},
		{"omise-secret-key", "", "pkey_test_" + fake(10105, 19, aLow), ""},
		{"tosspayments-secret-key", "", "test_gsk_" + b62(10106, 28), "test_gsk_" + b62(10106, 28)},
		{"tosspayments-secret-key", "", "test_ck_" + b62(10107, 28), ""},
		{"tosspayments-secret-key", "", "prj_test_sk_" + b62(10108, 28), ""},
		{"circle-api-key", "", "Bearer TEST_API_KEY:" + fake(10109, 32, aHex) + ":" + fake(10110, 32, aHex), "TEST_API_KEY:" + fake(10109, 32, aHex) + ":" + fake(10110, 32, aHex)},
		{"blockfrost-project-id", "", "preprod" + b62(10111, 32), "preprod" + b62(10111, 32)},
		{"blockfrost-project-id", "", "previewThumbnailContainerWrapperX", ""},
		{"turbopuffer-api-key", "", "tpuf_" + b62(10112, 32), "tpuf_" + b62(10112, 32)},
		{"flagsmith-server-side-key", "", "ser." + b62(10113, 22), "ser." + b62(10113, 22)},
		{"flagsmith-server-side-key", "", "user.firstName", ""},
		{"steel-api-key", "", "ste-" + b62(10114, 40), "ste-" + b62(10114, 40)},
		{"steel-api-key", "", "paste-" + b62(10115, 40), ""},
		{"chroma-cloud-api-key", "CHROMA_API_KEY", "ck-" + b62(10116, 44), "ck-" + b62(10116, 44)},
		{"chroma-cloud-api-key", "apiKey", "ck-" + b62(10117, 44), ""},
		{"zep-api-key", "ZEP_API_KEY", "z_" + b62(10118, 80), "z_" + b62(10118, 80)},
		{"zep-api-key", "api_key", "z_" + b62(10119, 80), ""},
		{"growthbook-secret-key", "growthbookKey", "secret_readonly_" + b62(10120, 32), "secret_readonly_" + b62(10120, 32)},
		{"zapier-mcp-connection-url", "", "https://mcp.zapier.com/api/v1/connect?token=" + b62(10121, 48), b62(10121, 48)},
		{"zapier-mcp-connection-url", "", "https://mcp.zapier.com/api/v1/connect?token=YOUR_CONNECTION_TOKEN", ""},
		{"smithery-mcp-url-api-key", "", "https://servers.smithery.ai/ws?profile=x&api_key=" + uuidOf(10122), uuidOf(10122)},
		{"kakao-rest-api-key", "", "KakaoAK " + fake(10123, 32, aHex), fake(10123, 32, aHex)},
		{"chatwork-api-token", "X-ChatWorkToken", fake(10124, 32, aHex), fake(10124, 32, aHex)},
		{"chatwork-api-token", "token", fake(10125, 32, aHex), ""},
		{"gcore-api-token", "GCORE_API_KEY", "7711$" + fake(10126, 64, aHex), "7711$" + fake(10126, 64, aHex)},
		{"gcore-api-token", "Authorization", "APIKey 29841_" + fake(10127, 64, aHex), "29841_" + fake(10127, 64, aHex)},
		{"gcore-api-token", "token", "29841_" + fake(10128, 64, aHex), ""},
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
			t.Errorf("%s: %q matched %v", c.id, c.value, got)
		}
		if c.want != "" && strings.Join(got, ",") != c.want {
			t.Errorf("%s: %q got %v, want %q", c.id, c.value, got, c.want)
		}
	}
}
