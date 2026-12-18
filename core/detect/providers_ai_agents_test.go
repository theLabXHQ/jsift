package detect

import (
	"strings"
	"testing"
)

// Gated runs of the providers_ai_agents detectors on hits, near misses and substring
// traps in key names.
func TestGapH2(t *testing.T) {
	b62 := func(seed uint32, n int) string { return fake(seed, n, aB62) }
	hx := func(seed uint32, n int) string { return fake(seed, n, aHex) }
	b32 := func(seed uint32, n int) string { return fake(seed, n, b32Low) }
	cko := "sk_sbox_" + b32(13900, 27)
	ckoLive := "sk_" + b32(13901, 27)
	fk := "fk-" + b62(13902, 48)
	cases := []struct {
		id, key, value, want string
	}{
		{"checkout-nas-secret-key", "", "Bearer " + cko, cko},
		{"checkout-nas-secret-key", "CKO_SECRET_KEY", ckoLive, ckoLive},
		{"checkout-nas-secret-key", "", "sk_" + strings.Repeat("abc", 9), ""},
		{"checkout-nas-secret-key", "", "sk_" + hx(13903, 48), ""},
		{"payjp-secret-key", "PAYJP_SECRET_KEY", "sk_live_" + hx(13904, 24), "sk_live_" + hx(13904, 24)},
		{"payjp-secret-key", "", "sk_live_" + b62(13905, 24), ""},
		{"botpress-personal-access-token", "", "bp_pat_" + b62(13906, 40), "bp_pat_" + b62(13906, 40)},
		{"vespa-cloud-data-plane-token", "", "vespa_cloud_" + b62(13907, 43), "vespa_cloud_" + b62(13907, 43)},
		{"vespa-cloud-data-plane-token", "", "vespa_cloud_application_name_here", ""},
		{"coreweave-api-access-token", "", "CW-SECRET-" + b62(13908, 40), "CW-SECRET-" + b62(13908, 40)},
		{"factory-api-key", "FACTORY_API_KEY", fk, fk},
		{"factory-api-key", "ARTIFACTORY_API_KEY", fk, ""},
		{"factory-api-key", "foreign_key", fk, ""},
		{"composio-project-api-key", "COMPOSIO_API_KEY", "ak_" + b62(13909, 20), "ak_" + b62(13909, 20)},
		{"composio-project-api-key", "AWS_KEY", "ak_" + b62(13909, 20), ""},
		{"dust-api-key", "DUST_API_KEY", hx(13910, 40), hx(13910, 40)},
		{"dust-api-key", "INDUSTRY_API_KEY", hx(13910, 40), ""},
		{"rime-api-key", "RIME_API_KEY", b62(13911, 40), b62(13911, 40)},
		{"rime-api-key", "PRIME_API_KEY", b62(13911, 40), ""},
		{"rime-api-key", "RUNTIME_API_KEY", b62(13911, 40), ""},
		{"reka-api-key", "EUREKA_API_KEY", b62(13912, 48), ""},
		{"writer-api-key", "TYPEWRITER_API_KEY", b62(13913, 43), ""},
		{"writer-api-key", "WRITER_API_KEY", b62(13913, 43), b62(13913, 43)},
		{"flare-api-key", "CLOUDFLARE_API_TOKEN", b62(13914, 48), ""},
		{"flare-api-key", "FLARE_API_KEY", b62(13914, 48), b62(13914, 48)},
		{"mend-user-key", "RECOMMEND_API_KEY", hx(13915, 64), ""},
		{"mend-user-key", "MEND_USER_KEY", hx(13915, 64), hx(13915, 64)},
		{"agno-api-key", "AGNOSTIC_API_KEY", b62(13916, 40), ""},
		{"naver-developers-client-secret", "BITCOINAVERAGE_CLIENT_SECRET", b62(13917, 10), ""},
		{"naver-developers-client-secret", "NAVER_CLIENT_SECRET", b62(13917, 10), b62(13917, 10)},
		{"ipinfo-access-token", "IPINFO_TOKEN", hx(13918, 14), hx(13918, 14)},
		{"ipinfo-access-token", "IPINFODB_API_KEY", hx(13918, 14), ""},
		{"v0-api-key", "ENV0_API_KEY", b62(13919, 40), ""},
		{"v0-api-key", "V0_API_KEY", b62(13919, 40), b62(13919, 40)},
		{"tap-payments-secret-key", "TAP_SECRET_KEY", "sk_live_" + b62(13920, 24), "sk_live_" + b62(13920, 24)},
		{"tap-payments-secret-key", "UNTAP_SECRET", "sk_live_" + b62(13920, 24), ""},
		{"hibp-api-key", "HIBP_API_KEY", hx(13921, 32), hx(13921, 32)},
		{"kakao-admin-key", "KAKAO_ADMIN_KEY", hx(13922, 32), hx(13922, 32)},
		{"kakao-admin-key", "KAKAO_JS_KEY", hx(13922, 32), ""},
		{"tencent-cloud-secret-key", "TENCENTCLOUD_SECRET_KEY", b62(13923, 32), b62(13923, 32)},
		{"spur-api-token", "SPURIOUS_TOKEN", b62(13924, 30), ""},
		{"freee-client-secret", "FREEE_CLIENT_SECRET", b62(13925, 40), b62(13925, 40)},
		{"freee-client-secret", "REFREEE_TOKEN", b62(13925, 40), ""},
		{"letta-api-key", "LETTA_API_KEY", "your-letta-api-key-here", ""},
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
			t.Errorf("%s: %q (key %q) matched %v", c.id, c.value, c.key, got)
		}
		if c.want != "" && strings.Join(got, ",") != c.want {
			t.Errorf("%s: %q (key %q) got %v, want %q", c.id, c.value, c.key, got, c.want)
		}
	}
}
