package detect

import (
	"strings"
	"testing"
)

// Gated runs of the providers_games_iot detectors on hits, near misses and substring
// traps in key names.
func TestGapF2(t *testing.T) {
	b62 := func(seed uint32, n int) string { return fake(seed, n, aB62) }
	hx := func(seed uint32, n int) string { return fake(seed, n, aHex) }
	up := func(seed uint32, n int) string { return fake(seed, n, aUp) }
	ha := f2HAJWT(hx(12700, 32))
	haOther := makeJWT(`{"alg":"HS256"}`, `{"iss":"`+hx(12701, 32)+`","iat":1730000000,"exp":2045360000,"role":"admin"}`)
	sig := b62(12702, 43) + "%3D"
	cases := []struct {
		id, key, value, want string
	}{
		{"steam-web-api-key", "STEAM_API_KEY", strings.ToUpper(hx(12703, 32)), strings.ToUpper(hx(12703, 32))},
		{"steam-web-api-key", "upsteamApiKey", strings.ToUpper(hx(12703, 32)), ""},
		{"steam-web-api-key", "STEAM_API_KEY", strings.Repeat("A", 32), ""},
		{"unity-service-account-secret", "UNITY_SERVICE_ACCOUNT_SECRET", b62(12704, 32), b62(12704, 32)},
		{"unity-service-account-secret", "COMMUNITY_SECRET", b62(12704, 32), ""},
		{"unity-service-account-secret", "OPPORTUNITY_SECRET_KEY", b62(12704, 32), ""},
		{"photon-app-id", "photonAppId", uuidOf(12705), uuidOf(12705)},
		{"epic-eos-client-secret", "EOS_CLIENT_SECRET", b62(12706, 43), b62(12706, 43)},
		{"epic-eos-client-secret", "videos_client_secret", b62(12706, 43), ""},
		{"playfab-secret-key", "PLAYFAB_DEV_SECRET_KEY", up(12707, 52), up(12707, 52)},
		{"nakama-signing-key", "NAKAMA_SESSION_ENCRYPTION_KEY", b62(12708, 32), b62(12708, 32)},
		{"nakama-http-key", "NAKAMA_HTTP_KEY", "defaulthttpkey", ""},
		{"particle-cloud-access-token", "PARTICLE_ACCESS_TOKEN", hx(12709, 40), hx(12709, 40)},
		{"particle-cloud-access-token", "antiparticle_token", hx(12709, 40), ""},
		{"tuya-access-secret", "TUYA_ACCESS_SECRET", b62(12710, 32), b62(12710, 32)},
		{"soracom-auth-key", "SORACOM_AUTH_KEY", "secret-" + b62(12711, 64), "secret-" + b62(12711, 64)},
		{"soracom-auth-key", "SORACOM_AUTH_KEY", "secret-xxxxxxxxxx", ""},
		{"home-assistant-long-lived-token", "HASS_TOKEN", ha, ha},
		{"home-assistant-long-lived-token", "HASS_TOKEN", haOther, ""},
		{"home-assistant-long-lived-token", "chassis_token", ha, ""},
		{"mqtt-broker-password", "MQTT_PASSWORD", b62(12712, 20), b62(12712, 20)},
		{"mqtt-broker-password", "MQTT_PASSWORD", "your_mqtt_password", ""},
		{"azure-iot-sas-token", "", "SharedAccessSignature sr=acme.azure-devices.net%2Fdevices%2Fd1&sig=" + sig + "&se=2045360000", sig},
		{"azure-iot-sas-token", "", "SharedAccessSignature sr=acme.servicebus.windows.net&sig=" + sig + "&se=2045360000", ""},
		{"moodle-webservice-token-url", "", "https://lms.acme.edu/webservice/rest/server.php?wsfunction=x&wstoken=" + hx(12713, 32), hx(12713, 32)},
		{"canvas-lms-access-token", "CANVAS_API_TOKEN", "7~" + b62(12714, 64), "7~" + b62(12714, 64)},
		{"canvas-lms-access-token", "realms_token", "7~" + b62(12714, 64), ""},
		{"genius-access-token", "signupgenius_token", b62(12715, 64), ""},
		{"genius-access-token", "GENIUS_ACCESS_TOKEN", b62(12715, 64), b62(12715, 64)},
		{"storacha-agent-private-key", "W3_PRINCIPAL", "MgCb" + b62(12716, 88) + "=", "MgCb" + b62(12716, 88) + "="},
		{"edgegap-api-token-header", "EDGEGAP_AUTH", "token " + uuidOf(12717), uuidOf(12717)},
		{"what3words-api-key", "W3W_API_KEY", "Q7" + up(12718, 6), "Q7" + up(12718, 6)},
		{"lastfm-shared-secret", "LASTFM_SHARED_SECRET", hx(12719, 32), hx(12719, 32)},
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
