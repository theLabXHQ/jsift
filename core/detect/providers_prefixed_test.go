package detect

import "testing"

func TestC3Short(t *testing.T) {
	for s, want := range map[string]bool{
		"a1B2c3D4": true,
		"abcdefgh": false, // no digit
		"aaaa1111": false, // repeated
		"12345678": false, // no letter
	} {
		if got := c3Short(s); got != want {
			t.Errorf("c3Short(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestC3AdobeIMS(t *testing.T) {
	ims := makeJWT(`{"alg":"RS256","x5u":"ims-na1-key-at-1.cer"}`, `{"type":"refresh_token","client_id":"abc123","as":"ims-na1","expires_in":"1209600000"}`)
	sp := c3AdobeIMS(Input{Value: "Bearer " + ims})
	if len(sp) != 1 || sp[0].Secret != ims || sp[0].Extra["token_type"] != "refresh_token" {
		t.Fatalf("IMS token not reported as a refresh token: %+v", sp)
	}
	other := makeJWT(`{"alg":"RS256"}`, `{"iss":"https://idp.example.org/","type":"access_token"}`)
	if sp := c3AdobeIMS(Input{Value: other}); len(sp) != 0 {
		t.Fatalf("non-IMS JWT reported: %+v", sp)
	}
}

// a provider word inside an unrelated key must not open the gate
func TestC3ContextWords(t *testing.T) {
	val := fake(9999, 48, aB62)
	for _, d := range All() {
		if d.ID != "hume-api-key" && d.ID != "comet-api-key" {
			continue
		}
		for _, key := range []string{"volume_key", "cometchat_api_key"} {
			if sp := d.Match(Input{Key: key, Value: val}); len(sp) != 0 {
				t.Errorf("%s fired under key %q", d.ID, key)
			}
		}
	}
}
