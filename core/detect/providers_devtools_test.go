package detect

import (
	"strings"
	"testing"
)

// Gated runs of the providers_devtools detectors on hits and near misses.
func TestGapD1(t *testing.T) {
	b62 := func(seed uint32, n int) string { return fake(seed, n, aB62) }
	hex := func(seed uint32, n int) string { return fake(seed, n, aHex) }
	cases := []struct {
		id, key, value, want string
	}{
		{"coralogix-api-key", "", "Bearer cxup_" + b62(10700, 30), "cxup_" + b62(10700, 30)},
		{"coralogix-api-key", "", "cxtp_abcdefghijklmnopqrstuvwxyz", ""},
		{"permit-api-key", "", "permit_key_" + b62(10701, 97), "permit_key_" + b62(10701, 97)},
		{"permit-api-key", "", "permit_key_" + b62(10702, 40), ""},
		{"svix-api-key", "", "testsk_" + b62(10703, 32), "testsk_" + b62(10703, 32)},
		{"svix-api-key", "", "sk_poll_" + b62(10704, 32) + ".eu", "sk_poll_" + b62(10704, 32) + ".eu"},
		{"svix-api-key", "", "sk_" + b62(10705, 32) + ".us", "sk_" + b62(10705, 32) + ".us"},
		{"svix-api-key", "", "sk_" + b62(10706, 32), ""},
		{"svix-api-key", "", "sk_live_" + b62(10707, 32) + ".eu", ""},
		{"depot-org-token", "", "depot_org_" + b62(10708, 40), "depot_org_" + b62(10708, 40)},
		{"arcade-api-key", "ARCADE_API_KEY", "arc_" + b62(10709, 40), "arc_" + b62(10709, 40)},
		{"arcade-api-key", "api_key", "arc_" + b62(10710, 40), ""},
		{"efi-pay-client-secret", "", "Client_Secret_" + hex(10711, 40), "Client_Secret_" + hex(10711, 40)},
		{"efi-pay-client-secret", "", "Client_Secret_Homolog", ""},
		{"coingecko-api-key", "x-cg-demo-api-key", "CG-" + b62(10712, 25), "CG-" + b62(10712, 25)},
		{"coingecko-api-key", "", "https://api.coingecko.com/api/v3/ping?x_cg_demo_api_key=CG-" + b62(10713, 25), "CG-" + b62(10713, 25)},
		{"coingecko-api-key", "id", "CG-" + b62(10714, 25), ""},
		{"pimlico-rpc-url-api-key", "", "https://api.pimlico.io/v2/sepolia/rpc?apikey=pim_" + b62(10715, 22), "pim_" + b62(10715, 22)},
		{"pimlico-rpc-url-api-key", "", "https://api.pimlico.io/v2/sepolia/rpc?apikey=YOUR_API_KEY_HERE", ""},
		{"promptlayer-api-key", "PROMPTLAYER_API_KEY", "pl_" + hex(10716, 32), "pl_" + hex(10716, 32)},
		{"promptlayer-api-key", "PROMPTLAYER_API_KEY", "pl_your_promptlayer_api_key", ""},
		{"transbank-api-key-secret", "Tbk-Api-Key-Secret", strings.ToUpper(hex(10717, 64)), strings.ToUpper(hex(10717, 64))},
		{"transbank-api-key-secret", "Tbk-Api-Key-Secret", transbankIntegrationSecret, ""},
		{"transbank-api-key-secret", "Tbk-Api-Key-Id", "597055555532", ""},
		{"vtex-app-token", "X-VTEX-API-AppToken", strings.ToUpper(fake(10718, 100, "abcdefghijklmnopqrstuvwxyz")), strings.ToUpper(fake(10718, 100, "abcdefghijklmnopqrstuvwxyz"))},
		{"vtex-app-token", "X-VTEX-API-AppKey", "vtexappkey-acme-ABCDEF", ""},
		{"conekta-private-key", "CONEKTA_PRIVATE_KEY", "key_" + b62(10719, 27), "key_" + b62(10719, 27)},
		{"conekta-private-key", "CONEKTA_PUBLIC_KEY", "key_" + b62(10720, 27), ""},
		{"culqi-secret-key", "culqiSecretKey", "sk_test_" + b62(10721, 16), "sk_test_" + b62(10721, 16)},
		{"culqi-secret-key", "culqiPublicKey", "pk_test_" + b62(10722, 16), ""},
		{"kintone-api-token", "X-Cybozu-API-Token", b62(10723, 40), b62(10723, 40)},
		{"backlog-api-key", "BACKLOG_API_KEY", b62(10724, 64), b62(10724, 64)},
		{"backlog-api-key", "backlog_api_key", "please-set-your-backlog-api-key-here-xxxx", ""},
		{"thirdweb-secret-key", "THIRDWEB_SECRET_KEY", fake(10725, 86, aB64U), fake(10725, 86, aB64U)},
		{"thirdweb-secret-key", "THIRDWEB_CLIENT_ID", hex(10726, 32), ""},
		{"payu-merchant-salt", "PAYU_MERCHANT_SALT", b62(10727, 32), b62(10727, 32)},
		{"payu-merchant-salt", "payUrlKey", b62(10728, 32), ""},
		{"dune-api-key", "DUNE_API_KEY", b62(10729, 32), b62(10729, 32)},
		{"sambanova-api-key", "SAMBANOVA_API_KEY", uuidOf(10730), uuidOf(10730)},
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
