package detect

import (
	"strings"
	"testing"
)

// Gated runs of the providers_b2b detectors on hits, near misses and substring
// traps in key names.
func TestGapG2(t *testing.T) {
	b62 := func(seed uint32, n int) string { return fake(seed, n, aB62) }
	hx := func(seed uint32, n int) string { return fake(seed, n, aHex) }
	sr := "DCRA1-" + hx(13300, 32)
	mg := hx(13301, 32) + "-" + hx(13302, 8) + "-" + hx(13303, 8)
	cases := []struct {
		id, key, value, want string
	}{
		{"smartrecruiters-api-key", "", `{"X-SmartToken":"` + sr + `"}`, sr},
		{"smartrecruiters-api-key", "", "DCRA1-" + strings.Repeat("x", 32), ""},
		{"smartrecruiters-smarttoken", "SMARTRECRUITERS_API_KEY", sr, ""},
		{"remote-api-token", "", "Bearer ra_live_" + b62(13304, 40), "ra_live_" + b62(13304, 40)},
		{"plaid-processor-token", "", "processor-sandbox-" + uuidOf(13305), "processor-sandbox-" + uuidOf(13305)},
		{"lever-api-key", "LEVER_API_KEY", b62(13306, 48), b62(13306, 48)},
		{"lever-api-key", "clever_api_key", b62(13306, 48), ""},
		{"gusto-api-token", "GUSTO_ACCESS_TOKEN", b62(13307, 43), b62(13307, 43)},
		{"gusto-api-token", "AUGUSTO_TOKEN", b62(13307, 43), ""},
		{"deel-api-token", "DEEL_API_TOKEN", b62(13308, 48), b62(13308, 48)},
		{"deel-api-token", "aandeel_api_key", b62(13308, 48), ""},
		{"sage-client-secret", "SAGE_CLIENT_SECRET", b62(13309, 40), b62(13309, 40)},
		{"sage-client-secret", "message_secret", b62(13309, 40), ""},
		{"heap-api-key", "HEAP_API_KEY", b62(13310, 36), b62(13310, 36)},
		{"heap-api-key", "cheap_api_key", b62(13310, 36), ""},
		{"make-api-token", "MAKE_API_TOKEN", uuidOf(13311), uuidOf(13311)},
		{"make-api-token", "remake_api_token", uuidOf(13311), ""},
		{"make-api-token", "cmake_api_key", uuidOf(13311), ""},
		{"gong-access-key-secret", "GONG_ACCESS_KEY_SECRET", b62(13312, 64), b62(13312, 64)},
		{"gong-access-key-secret", "longong_secret", b62(13312, 64), ""},
		{"folk-api-key", "norfolk_api_key", b62(13313, 40), ""},
		{"zoom-webhook-secret-token", "ZOOM_WEBHOOK_SECRET_TOKEN", b62(13314, 22), b62(13314, 22)},
		{"zoom-webhook-secret-token", "zoominfo_webhook_secret", b62(13314, 22), ""},
		{"mailgun-api-key-v2", "MAILGUN_API_KEY", mg, mg},
		{"mailgun-api-key-v2", "MAILGUN_API_KEY", "your-mailgun-api-key", ""},
		{"n8n-encryption-key", "N8N_ENCRYPTION_KEY", b62(13315, 32), b62(13315, 32)},
		{"n8n-encryption-key", "N8N_API_KEY", b62(13315, 32), ""},
		{"bamboohr-api-key", "BAMBOOHR_API_KEY", hx(13316, 40), hx(13316, 40)},
		{"segment-write-key", "SEGMENT_WRITE_KEY", b62(13317, 32), b62(13317, 32)},
		{"segment-write-key", "subsegment_write_key", b62(13317, 32), ""},
		{"twilio-api-key-secret", "TWILIO_API_SECRET", b62(13318, 32), b62(13318, 32)},
		{"hubspot-cli-personal-access-key", "personalAccessKey", "CiR" + b62(13319, 120), ""},
		{"acuity-api-key", "VACUITY_API_KEY", hx(13320, 32), ""},
		{"workable-api-token", "networkable_token", hx(13321, 64), ""},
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
	// the CLI config file names the product in its path
	d := ByID("hubspot-cli-personal-access-key")
	pak := "CiR" + b62(13319, 120)
	if got := d.RunGated(&Input{Value: pak, Key: "personalAccessKey", Path: "hubspot.config.yml"}); len(got) != 1 {
		t.Errorf("hubspot-cli-personal-access-key: hubspot.config.yml path: got %v", got)
	}
}

// Companions of the paired providers_b2b checks (providers_b2b_pairs.go).
func TestGapG2Pairs(t *testing.T) {
	hx := func(seed uint32, n int) string { return fake(seed, n, aHex) }
	key := hx(13330, 40)
	cases := []struct {
		id, src, secret, want string
	}{
		{"acuity-api-key", `ACUITY_USER_ID=1234567` + "\n" + `ACUITY_API_KEY=` + hx(13331, 32), hx(13331, 32), "1234567"},
		{"aircall-api-token", `{"aircall":{"api_id":"` + hx(13332, 32) + `","api_token":"` + hx(13333, 32) + `"}}`, hx(13333, 32), hx(13332, 32)},
		{"crisp-api-token", `CRISP_IDENTIFIER=` + uuidOf(13334) + "\nCRISP_KEY=" + hx(13335, 64), hx(13335, 64), uuidOf(13334)},
		{"vonage-api-secret", `VONAGE_API_KEY=1a2b3c4d` + "\nVONAGE_API_SECRET=AbCdEf0123456789", "AbCdEf0123456789", "1a2b3c4d"},
		{"bamboohr-api-key", `BAMBOOHR_SUBDOMAIN=acme-corp` + "\nBAMBOOHR_API_KEY=" + key, key, "acme-corp"},
		{"bamboohr-api-key", `url="https://api.bamboohr.com/api/gateway.php/acme/v1/"; k="` + key + `"`, key, "acme"},
		{"bamboohr-api-key", `k="` + key + `"; u="https://api.bamboohr.com/api/gateway.php/acme/v1/"`, key, "acme"},
		{"bamboohr-api-key", `u="https://initech.bamboohr.com/api/v1/meta/company"; k="` + key + `"`, key, "initech"},
		{"zendesk-oauth-token", `base="https://initech.zendesk.com/api/v2"; zendesk_bearer="` + hx(13336, 64) + `"`, hx(13336, 64), "initech"},
		{"zendesk-oauth-token", `see https://developer.zendesk.com/ ; zendesk_bearer="` + hx(13336, 64) + `"`, hx(13336, 64), ""},
	}
	for _, c := range cases {
		d := ByID(c.id)
		if d == nil || d.Pair == nil {
			t.Fatalf("%s: no pair finder", c.id)
		}
		at := strings.Index(c.src, c.secret)
		if got := d.Pair([]byte(c.src), at, c.secret); got != c.want {
			t.Errorf("%s: pair in %q = %q, want %q", c.id, c.src, got, c.want)
		}
	}
}
