package detect

import (
	"strings"
	"testing"
)

// Gated runs of the providers_mobile_analytics detectors on hits and near misses.
func TestGapD2(t *testing.T) {
	b62 := func(seed uint32, n int) string { return fake(seed, n, aB62) }
	hx := func(seed uint32, n int) string { return fake(seed, n, aHex) }
	cases := []struct {
		id, key, value, want string
	}{
		{"infobip-api-key", "Authorization", "App " + hx(11200, 32) + "-" + uuidOf(11201), hx(11200, 32) + "-" + uuidOf(11201)},
		{"infobip-api-key", "INFOBIP_API_KEY", hx(11202, 32) + "-" + uuidOf(11203), hx(11202, 32) + "-" + uuidOf(11203)},
		{"infobip-api-key", "api_key", hx(11204, 32) + "-" + uuidOf(11205), ""},
		{"mollie-api-key", "MOLLIE_API_KEY", "test_" + b62(11206, 30), "test_" + b62(11206, 30)},
		{"mollie-api-key", "CAT_API_KEY", "live_" + b62(11207, 30), ""},
		{"revenuecat-secret-key", "REVENUECAT_API_KEY", "sk_" + b62(11208, 32), "sk_" + b62(11208, 32)},
		{"revenuecat-secret-key", "STRIPE_SECRET_KEY", "sk_" + b62(11209, 32), ""},
		{"revenuecat-public-sdk-key", "", "goog_" + b62(11210, 27), "goog_" + b62(11210, 27)},
		{"branch-io-secret", "", "secret_test_" + b62(11211, 32), "secret_test_" + b62(11211, 32)},
		{"aftership-api-key", "", "asat_" + hx(11212, 32), "asat_" + hx(11212, 32)},
		{"tbank-invest-api-token", "", "t." + fake(11213, 86, aB64U), "t." + fake(11213, 86, aB64U)},
		{"tbank-invest-api-token", "", "t.thisIsAVeryLongPropertyNameUsedInsideSomeMinifiedJavaScriptBundleCode", ""},
		{"yoomoney-oauth-token", "", "410011234567890." + fake(11214, 103, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"), "410011234567890." + fake(11214, 103, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")},
		{"openpipe-api-key", "", "opk_" + hx(11215, 42), "opk_" + hx(11215, 42)},
		{"deepsource-pat", "", "dsp_" + b62(11216, 40), "dsp_" + b62(11216, 40)},
		{"deepsource-pat", "", "dsp_processSampleBufferForChannelNumber", ""},
		{"chromatic-project-token", "", "chpt_" + hx(11217, 14), "chpt_" + hx(11217, 14)},
		{"smtp2go-api-key", "", "api-" + strings.ToUpper(hx(11218, 32)), "api-" + strings.ToUpper(hx(11218, 32))},
		{"smtp2go-api-key", "", "api-" + hx(11219, 32), ""},
		{"thegraph-gateway-api-key", "", "https://gateway.thegraph.com/api/" + hx(11220, 32) + "/subgraphs/id/x", hx(11220, 32)},
		{"chainstack-node-url", "", "https://ethereum-mainnet.core.chainstack.com/" + hx(11221, 32), hx(11221, 32)},
		{"getblock-access-token-url", "", "https://go.getblock.io/" + hx(11222, 32) + "/", hx(11222, 32)},
		{"cronitor-telemetry-url", "", "https://cronitor.link/p/" + hx(11223, 32) + "/job", hx(11223, 32)},
		{"2factor-api-key-url", "", "https://2factor.in/API/V1/" + uuidOf(11224) + "/BAL/SMS", uuidOf(11224)},
		{"eppo-sdk-key", "", b62(11225, 15) + ".ZWg9" + b62(11226, 24), b62(11225, 15) + ".ZWg9" + b62(11226, 24)},
		{"jpush-master-secret", "JPUSH_MASTER_SECRET", hx(11227, 24), hx(11227, 24)},
		{"jpush-master-secret", "JPUSH_APP_KEY", hx(11228, 24), ""},
		{"qiniu-secret-key", "QINIU_SECRET_KEY", fake(11229, 40, aB64U), fake(11229, 40, aB64U)},
		{"braze-rest-api-key", "BRAZE_REST_API_KEY", uuidOf(11230), uuidOf(11230)},
		{"braze-rest-api-key", "BRAZE_SDK_API_KEY", uuidOf(11231), ""},
		{"okx-api-secret", "OKX_SECRET_KEY", strings.ToUpper(hx(11232, 32)), strings.ToUpper(hx(11232, 32))},
		{"okx-api-secret", "OKX_API_KEY", uuidOf(11233), ""},
		{"meilisearch-master-key", "MEILI_MASTER_KEY", hx(11234, 64), hx(11234, 64)},
		{"meilisearch-master-key", "MEILI_SEARCH_KEY", hx(11235, 64), ""},
		{"singular-api-key", "singular", b62(11236, 32), ""},
		{"vimeo-access-token", "VIMEO_ACCESS_TOKEN", hx(11237, 32), hx(11237, 32)},
		{"timeweb-cloud-api-token", "TIMEWEB_TOKEN", "not-a-jwt-" + b62(11238, 30), ""},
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
